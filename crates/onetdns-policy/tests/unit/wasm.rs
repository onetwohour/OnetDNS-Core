use std::cmp::Ordering;

use onetdns_core::memory::Budget;

use super::*;

const POLICY_WAT: &str = r#"
        (module
          (memory (export "memory") 1)
          (global $next (mut i32) (i32.const 1024))
          (func (export "alloc") (param $len i32) (result i32)
            (local $p i32)
            (local.set $p (global.get $next))
            (global.set $next (i32.add (global.get $next) (local.get $len)))
            (local.get $p))
          (func (export "evaluate") (param $ptr i32) (param $len i32) (result i32)
            (if (result i32)
                (i32.eq
                  (i32.load16_u (i32.add (local.get $ptr) (i32.const 2)))
                  (i32.const 28))
              (then (i32.const 2))
              (else
                (if (result i32)
                    (i32.and
                      (i32.gt_u
                        (i32.load16_u (i32.add (local.get $ptr) (i32.const 32)))
                        (i32.const 0))
                      (i32.eq
                        (i32.load8_u (i32.add (local.get $ptr) (i32.const 36)))
                        (i32.const 120)))
                  (then (i32.const 2))
                  (else
                    (if (result i32)
                        (i32.eq
                          (i32.load8_u (i32.add (local.get $ptr) (i32.const 8)))
                          (i32.const 10))
                      (then
                        ;; 주소 슬롯에 192.168.0.1 기록 후 Rewrite(4) 반환.
                        (i32.store8 (i32.add (local.get $ptr) (i32.const 8)) (i32.const 192))
                        (i32.store8 (i32.add (local.get $ptr) (i32.const 9)) (i32.const 168))
                        (i32.store8 (i32.add (local.get $ptr) (i32.const 10)) (i32.const 0))
                        (i32.store8 (i32.add (local.get $ptr) (i32.const 11)) (i32.const 1))
                        (i32.const 4))
                      (else (i32.const 0)))))))))
    "#;

fn name(text: &str) -> &'static Name {
    Box::leak(Box::new(Name::from_str(text).unwrap()))
}

fn input(qname: &str, qtype: u16) -> PolicyInput<'static> {
    input_ip(qname, qtype, "1.2.3.4")
}

fn input_ip(qname: &str, qtype: u16, ip: &str) -> PolicyInput<'static> {
    PolicyInput {
        client: ip.parse().unwrap(),
        qname: name(qname),
        qtype,
        unix_time: 0,
        local_minute_of_week: 0,
        transport: crate::QueryTransport::Do53Udp,
        client_id: None,
        authenticated: false,
    }
}

#[test]
fn the_sample_plugin_loads_and_decides() {
    let wasm = wat::parse_str(include_str!("../../examples/sample_policy.wat")).unwrap();
    let p = WasmPolicy::from_wasm(&wasm).expect("예제 플러그인이 현재 ABI로 로드되어야 합니다");
    assert_eq!(
        p.evaluate(&input("xample.com", 1)),
        Action::Block,
        "x로 시작하는 이름은 차단해야 합니다"
    );
    assert_eq!(
        p.evaluate(&input("good.com", 65)),
        Action::Refuse,
        "HTTPS 질의는 거부해야 합니다"
    );
    assert_eq!(
        p.evaluate(&input("good.com", 1)),
        Action::Continue,
        "나머지 질의는 넘겨야 합니다"
    );
    assert_eq!(
        p.metrics().error_total,
        0,
        "예제 플러그인이 실패하면 안 됩니다"
    );
}

#[test]
fn wasm_policy_blocks_by_qtype() {
    let wasm = wat::parse_str(POLICY_WAT).unwrap();
    let p = WasmPolicy::from_wasm(&wasm).unwrap();
    assert_eq!(
        p.evaluate(&input("good.com", 28)),
        Action::Block,
        "AAAA 차단"
    );
    assert_eq!(
        p.evaluate(&input("good.com", 1)),
        Action::Continue,
        "A 통과"
    );
}

#[test]
fn representative_policy_fuel_usage_is_bounded() {
    let wasm = wat::parse_str(POLICY_WAT).unwrap();
    let p = WasmPolicy::from_wasm(&wasm).unwrap();
    let inputs = [
        input("good.com", 28),
        input("xtracker.com", 1),
        input_ip("a.com", 1, "10.1.2.3"),
    ];
    let mut max_used = 0;
    for input in inputs {
        let mut fuel = FUEL_LIMIT;
        p.decide(Hook::Query(p.evaluate), &mut fuel, |context| {
            write_query(context, &input)
        });
        max_used = max_used.max(FUEL_LIMIT - fuel);
    }
    assert_eq!(p.metrics().error_total, 0);
    assert!(max_used <= 256, "대표 정책 fuel 사용량: {max_used}");
}

#[test]
#[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
fn bench_representative_policy_evaluation() {
    let wasm = wat::parse_str(POLICY_WAT).unwrap();
    let policy = WasmPolicy::from_wasm(&wasm).unwrap();
    let query = input("good.com", 1);
    assert_eq!(policy.evaluate(&query), Action::Continue);

    const ITERATIONS: u32 = 200_000;
    let start = std::time::Instant::now();
    for _ in 0..ITERATIONS {
        std::hint::black_box(policy.evaluate(std::hint::black_box(&query)));
    }
    let elapsed = start.elapsed();
    eprintln!(
        "wasm policy evaluate: {:.1} ns/op ({} iterations, {:?})",
        elapsed.as_nanos() as f64 / f64::from(ITERATIONS),
        ITERATIONS,
        elapsed
    );
}

#[test]
fn wasm_rewrite_action_reads_ip_from_buffer() {
    let wasm = wat::parse_str(POLICY_WAT).unwrap();
    let p = WasmPolicy::from_wasm(&wasm).unwrap();
    assert_eq!(
        p.evaluate(&input_ip("a.com", 1, "10.1.2.3")),
        Action::Rewrite(Ipv4Addr::new(192, 168, 0, 1)),
        "사설 클라 → rewrite"
    );
    assert_eq!(
        p.evaluate(&input_ip("a.com", 1, "8.8.8.8")),
        Action::Continue,
        "전역 클라 → 통과"
    );
}

#[test]
fn wasm_ipv6_client_passed_without_panic() {
    let wasm = wat::parse_str(POLICY_WAT).unwrap();
    let p = WasmPolicy::from_wasm(&wasm).unwrap();
    assert_eq!(
        p.evaluate(&input_ip("good.com", 28, "2001:db8::1")),
        Action::Block
    );
    assert_eq!(
        p.evaluate(&input_ip("good.com", 1, "2001:db8::1")),
        Action::Continue
    );
}

#[test]
fn infinite_loop_plugin_is_bounded_by_fuel_and_refused_by_default() {
    const LOOP_WAT: &str = r#"
            (module
              (memory (export "memory") 1)
              (func (export "alloc") (param i32) (result i32) (i32.const 0))
              (func (export "evaluate") (param i32 i32) (result i32)
                (loop $l (br $l))
                (i32.const 2)))
        "#;
    let wasm = wat::parse_str(LOOP_WAT).unwrap();
    let p = WasmPolicy::from_wasm(&wasm).unwrap();
    let start = std::time::Instant::now();
    assert_eq!(
        p.evaluate(&input("x.com", 1)),
        Action::Refuse,
        "무한루프 → 기본 fail-closed Refuse"
    );
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "fuel 상한으로 빠르게 종료"
    );
    let m = p.metrics();
    assert_eq!(m.eval_total, 1);
    assert_eq!(m.error_total, 1, "fuel 소진은 error로 계수");
    assert_eq!(m.timeout_total, 1, "fuel 소진은 timeout으로도 구분 계수");

    let wasm2 = wat::parse_str(LOOP_WAT).unwrap();
    let pc = WasmPolicy::from_wasm(&wasm2)
        .unwrap()
        .with_name("loopguard")
        .with_failure_mode(FailureMode::ClosedBlock);
    assert_eq!(
        pc.evaluate(&input("x.com", 1)),
        Action::Block,
        "fail-closed → Block"
    );
    let mc = pc.metrics();
    assert_eq!(mc.error_total, 1);
    assert_eq!(mc.block_total, 1, "fail-closed Block은 block_total 계수");
}

#[test]
fn failure_mode_parse() {
    assert_eq!(FailureMode::parse("open").unwrap(), FailureMode::Open);
    assert_eq!(
        FailureMode::parse("closed-block").unwrap(),
        FailureMode::ClosedBlock
    );
    assert_eq!(
        FailureMode::parse("closed-refuse").unwrap(),
        FailureMode::ClosedRefuse
    );
    for invalid in ["closed", "closed_block", "closed_refuse", "block", "refuse"] {
        assert!(FailureMode::parse(invalid).is_err(), "invalid={invalid}");
    }
    assert!(FailureMode::parse("garbage").is_err());
}

#[test]
fn wasm_policy_reads_qname_bytes() {
    let wasm = wat::parse_str(POLICY_WAT).unwrap();
    let p = WasmPolicy::from_wasm(&wasm).unwrap();
    assert_eq!(
        p.evaluate(&input("xtracker.com", 1)),
        Action::Block,
        "qname 'x' 차단"
    );
    assert_eq!(p.evaluate(&input("ytracker.com", 1)), Action::Continue);
}

#[test]
fn wasm_eval_reuses_module_without_state_leak() {
    let wasm = wat::parse_str(POLICY_WAT).unwrap();
    let p = WasmPolicy::from_wasm(&wasm).unwrap();
    for _ in 0..5 {
        assert_eq!(p.evaluate(&input("x.com", 1)), Action::Block);
        assert_eq!(p.evaluate(&input("y.com", 1)), Action::Continue);
    }
}

#[test]
fn every_call_starts_from_the_same_memory() {
    const STATEFUL_WAT: &str = r#"
            (module
              (memory (export "memory") 1)
              (data (i32.const 4096) "\ab")
              (func (export "alloc") (param i32) (result i32) (i32.const 1024))
              (func (export "evaluate") (param i32 i32) (result i32)
                (if (result i32) (i32.ne (i32.load8_u (i32.const 4096)) (i32.const 171))
                  (then (i32.const 2))
                  (else
                    (if (result i32) (i32.eqz (i32.load8_u (i32.const 2048)))
                      (then
                        (i32.store8 (i32.const 2048) (i32.const 7))
                        (i32.const 0))
                      (else (i32.const 2)))))))
        "#;
    let wasm = wat::parse_str(STATEFUL_WAT).unwrap();
    let p = WasmPolicy::from_wasm(&wasm).unwrap();
    for i in 0..4 {
        assert_eq!(
            p.evaluate(&input("a.com", 1)),
            Action::Continue,
            "{i}번째 평가에서 이전 평가 상태가 잔존"
        );
    }
}

const PAGES_WAT: &str = r#"
        (module
          (memory (export "memory") 40)
          (func (export "alloc") (param i32) (result i32) (i32.const 1024))
          (func (export "evaluate") (param $ptr i32) (param $len i32) (result i32)
            (local $left i32)
            (local.set $left (i32.load16_u (i32.add (local.get $ptr) (i32.const 2))))
            (loop $next
              (i32.store (i32.mul (local.get $left) (i32.const 4096)) (i32.const 1))
              (br_if $next (local.tee $left (i32.sub (local.get $left) (i32.const 1)))))
            (i32.const 2)))
    "#;

#[test]
fn a_plugin_pays_for_what_it_and_its_guests_hold() {
    let wasm = wat::parse_str(PAGES_WAT).unwrap();
    let budget = Arc::new(Budget::firm(1 << 20));
    let policy = WasmPolicy::within(&wasm, Share::beside(budget.clone(), 0)).unwrap();
    let loaded = budget.used();
    let guest = |policy: &WasmPolicy| {
        let seats = policy.seats.iter();
        let guests = seats.map(|seat| seat.0.lock_recover().guest.as_ref().map_or(0, Guest::bytes));
        guests.sum::<usize>()
    };
    let mut before = 0;
    for pages in [1, 10, 100] {
        assert_eq!(policy.evaluate(&input("a.com", pages)), Action::Block);
        let held = guest(&policy);
        assert!(held >= before + usize::from(pages) * 4096 / 2, "{held}");
        assert_eq!(budget.used(), loaded + held);
        before = held;
    }
    assert_eq!(policy.evaluate(&input("a.com", 1)), Action::Block);
    assert_eq!(budget.used(), loaded + before);

    let others = Share::new(budget.clone());
    assert!(others.resize(0, budget.unused()));
    assert_eq!(policy.evaluate(&input("a.com", 500)), Action::Block);
    assert_eq!(guest(&policy), 0, "치를 수 없는 게스트를 계속 쥐었습니다");
    assert_eq!(budget.used(), loaded + others.held());
    assert_eq!(policy.evaluate(&input("a.com", 1)), Action::Block);
    drop((policy, others));
    assert_eq!(budget.used(), 0);
}

#[test]
fn a_plugin_fits_when_its_module_and_what_its_start_fills_do() {
    let wats = ["", "(table 10000 funcref)"].map(|more| {
        format!(
            r#"(module (memory (export "memory") 1) {more}
                (func (export "alloc") (param i32) (result i32) (i32.const 1024))
                (func (export "evaluate") (param i32 i32) (result i32) (i32.const 0)))"#
        )
    });
    let filled = wats.map(|wat| {
        let wasm = wat::parse_str(wat).unwrap();
        let module = Arc::new(Module::parse(&wasm, usize::MAX).unwrap());
        let image = Image::new(&module, u64::MAX).unwrap().bytes();
        let fuel = (0..).find(|&fuel| Image::new(&module, fuel).is_ok());
        let filled = fuel.unwrap() as usize * BYTES_PER_FUEL;

        let load = |room| {
            let budget = Arc::new(Budget::firm(2 * room));
            let share = Share::beside(budget.clone(), 0);
            let others = Share::new(budget.clone());
            assert!(others.resize(0, budget.unused()));
            WasmPolicy::within(&wasm, share)
        };
        let least = module.bytes() + image.max(filled);
        let policy = load(least).unwrap();
        assert_eq!(policy.room.held(), module.bytes() + image);
        assert!(load(least - 1).is_err());
        filled.cmp(&image)
    });
    assert_eq!(filled, [Ordering::Less, Ordering::Greater]);
}

const CONTEXT_WAT: &str = r#"
        (module
          (memory (export "memory") 1)
          (global $next (mut i32) (i32.const 1024))
          (func (export "alloc") (param $len i32) (result i32)
            (local $p i32)
            (local.set $p (global.get $next))
            (global.set $next (i32.add (global.get $next) (local.get $len)))
            (local.get $p))
          (func (export "evaluate") (param $ptr i32) (param $len i32) (result i32)
            ;; transport(+4)가 DoH(3)면 Block
            (if (result i32)
                (i32.eq (i32.load8_u (i32.add (local.get $ptr) (i32.const 4))) (i32.const 3))
              (then (i32.const 2))
              (else
                ;; authenticated(+5)면 Allow
                (if (result i32)
                    (i32.eq (i32.load8_u (i32.add (local.get $ptr) (i32.const 5))) (i32.const 1))
                  (then (i32.const 1))
                  (else
                    ;; client_id_len(+34) > 0 이면 rewrite: 주소 슬롯(+8)에 기록 후 4
                    (if (result i32)
                        (i32.gt_u
                          (i32.load16_u (i32.add (local.get $ptr) (i32.const 34)))
                          (i32.const 0))
                      (then
                        (i32.store8 (i32.add (local.get $ptr) (i32.const 8)) (i32.const 192))
                        (i32.store8 (i32.add (local.get $ptr) (i32.const 9)) (i32.const 168))
                        (i32.store8 (i32.add (local.get $ptr) (i32.const 10)) (i32.const 0))
                        (i32.store8 (i32.add (local.get $ptr) (i32.const 11)) (i32.const 9))
                        (i32.const 4))
                      (else (i32.const 0)))))))))
    "#;

#[test]
fn evaluate_receives_transport_auth_and_client_id() {
    let wasm = wat::parse_str(CONTEXT_WAT).unwrap();
    let p = WasmPolicy::from_wasm(&wasm).unwrap();

    let mut doh = input("a.com", 1);
    doh.transport = crate::QueryTransport::Doh;
    assert_eq!(p.evaluate(&doh), Action::Block, "DoH 전송 → 차단");

    let mut authed = input("a.com", 1);
    authed.authenticated = true;
    assert_eq!(p.evaluate(&authed), Action::Allow, "인증 클라이언트 → 허용");

    let mut with_id = input("a.com", 1);
    with_id.client_id = Some("tv");
    assert_eq!(
        p.evaluate(&with_id),
        Action::Rewrite(Ipv4Addr::new(192, 168, 0, 9)),
        "client_id 존재 → 주소 슬롯 rewrite"
    );

    assert_eq!(p.evaluate(&input("a.com", 1)), Action::Continue);
}

#[test]
fn evaluate_bad_signature_is_rejected_on_load() {
    const BAD_SIGNATURE: &str = r#"
            (module
              (memory (export "memory") 1)
              (func (export "alloc") (param i32) (result i32) (i32.const 0))
              (func (export "evaluate") (param i32) (result i32) (i32.const 0)))
        "#;
    let wasm = wat::parse_str(BAD_SIGNATURE).unwrap();
    assert!(WasmPolicy::from_wasm(&wasm).is_err());
}

#[test]
fn unknown_return_code_triggers_fail_mode_not_continue() {
    const BAD_WAT: &str = r#"
            (module
              (memory (export "memory") 1)
              (func (export "alloc") (param i32) (result i32) (i32.const 0))
              (func (export "evaluate") (param i32 i32) (result i32)
                (i32.const 99)))
        "#;
    let wasm = wat::parse_str(BAD_WAT).unwrap();
    let p = WasmPolicy::from_wasm(&wasm).unwrap();
    assert_eq!(
        p.evaluate(&input("x.com", 1)),
        Action::Refuse,
        "미지정 코드는 Continue가 아니라 fail_mode"
    );
    assert_eq!(p.metrics().error_total, 1);

    let wasm2 = wat::parse_str(BAD_WAT).unwrap();
    let po = WasmPolicy::from_wasm(&wasm2)
        .unwrap()
        .with_failure_mode(FailureMode::Open);
    assert_eq!(
        po.evaluate(&input("x.com", 1)),
        Action::Continue,
        "fail-open 모드는 명시적 선택일 때만"
    );
}

#[test]
fn evaluate_context_receives_unix_time() {
    const TIME_WAT: &str = r#"
            (module
              (memory (export "memory") 1)
              (func (export "alloc") (param i32) (result i32) (i32.const 0))
              (func (export "evaluate") (param $ptr i32) (param $len i32) (result i32)
                (if (result i32)
                    (i64.eq
                      (i64.load (i32.add (local.get $ptr) (i32.const 24)))
                      (i64.const 12345))
                  (then (i32.const 2))
                  (else (i32.const 0)))))
        "#;
    let wasm = wat::parse_str(TIME_WAT).unwrap();
    let p = WasmPolicy::from_wasm(&wasm).unwrap();
    let mut at_noon = input("x.com", 1);
    at_noon.unix_time = 12345;
    assert_eq!(
        p.evaluate(&at_noon),
        Action::Block,
        "시간 전달 → 시간 기반 차단"
    );
    assert_eq!(
        p.evaluate(&input("x.com", 1)),
        Action::Continue,
        "다른 시각 → 통과"
    );
}

#[test]
fn multi_argument_evaluate_signature_is_rejected() {
    const BADSIG_WAT: &str = r#"
            (module
              (memory (export "memory") 1)
              (func (export "alloc") (param i32) (result i32) (i32.const 0))
              (func (export "evaluate") (param i32 i32 i32 i32 i32 i32) (result i32)
                (i32.const 0)))
        "#;
    let wasm = wat::parse_str(BADSIG_WAT).unwrap();
    assert!(WasmPolicy::from_wasm(&wasm).is_err());
}

#[test]
fn incomplete_module_is_rejected_on_load() {
    let wasm = wat::parse_str("(module (memory (export \"memory\") 1))").unwrap();
    assert!(WasmPolicy::from_wasm(&wasm).is_err());
}

#[test]
fn impossible_initial_instance_is_rejected_on_load() {
    const TOO_LARGE: &str = r#"
            (module
              (memory (export "memory") 1)
              (table 4294967295 funcref)
              (func (export "alloc") (param i32) (result i32) (i32.const 0))
              (func (export "evaluate") (param i32 i32) (result i32) (i32.const 0)))
        "#;
    const DATA_OUT_OF_BOUNDS: &str = r#"
            (module
              (memory (export "memory") 1)
              (func (export "alloc") (param i32) (result i32) (i32.const 0))
              (func (export "evaluate") (param i32 i32) (result i32) (i32.const 0))
              (data (i32.const 65535) "xx"))
        "#;
    for wat in [TOO_LARGE, DATA_OUT_OF_BOUNDS] {
        assert!(WasmPolicy::from_wasm(&wat::parse_str(wat).unwrap()).is_err());
    }
}

#[test]
fn invalid_alloc_and_response_signatures_are_rejected_on_load() {
    const BAD_ALLOC: &str = r#"
            (module
              (memory (export "memory") 1)
              (func (export "alloc") (param i64) (result i32) (i32.const 0))
              (func (export "evaluate") (param i32 i32) (result i32) (i32.const 0)))
        "#;
    const BAD_RESPONSE: &str = r#"
            (module
              (memory (export "memory") 1)
              (func (export "alloc") (param i32) (result i32) (i32.const 0))
              (func (export "evaluate") (param i32 i32) (result i32) (i32.const 0))
              (func (export "on_response") (param i32) (result i32) (i32.const 0)))
        "#;

    for wat in [BAD_ALLOC, BAD_RESPONSE] {
        let wasm = wat::parse_str(wat).unwrap();
        assert!(WasmPolicy::from_wasm(&wasm).is_err());
    }
}

#[test]
fn invalid_wasm_bytes_error_on_load() {
    assert!(WasmPolicy::from_wasm(b"not wasm").is_err());
}

const RESP_WAT: &str = r#"
        (module
          (memory (export "memory") 1)
          (global $next (mut i32) (i32.const 1024))
          (func (export "alloc") (param $len i32) (result i32)
            (local $p i32)
            (local.set $p (global.get $next))
            (global.set $next (i32.add (global.get $next) (local.get $len)))
            (local.get $p))
          (func (export "evaluate") (param i32 i32) (result i32) (i32.const 0))
          (func (export "on_response") (param $ptr i32) (param $len i32) (result i32)
            (local $count i32)
            (local $addr0 i32)
            ;; addr_count(+6)==0 → Pass
            (local.set $count (i32.load8_u (i32.add (local.get $ptr) (i32.const 6))))
            (if (result i32) (i32.eqz (local.get $count))
              (then (i32.const 0))
              (else
                ;; 첫 주소 항목 = ptr+10+qname_len, 주소 첫 바이트가 10이면 Block
                (local.set $addr0
                  (i32.add (i32.add (local.get $ptr) (i32.const 10))
                           (i32.load16_u (i32.add (local.get $ptr) (i32.const 8)))))
                (if (result i32)
                    (i32.eq (i32.load8_u (i32.add (local.get $addr0) (i32.const 1)))
                            (i32.const 10))
                  (then (i32.const 2))
                  (else (i32.const 0)))))))
    "#;

#[test]
fn response_hook_blocks_private_answers() {
    let wasm = wat::parse_str(RESP_WAT).unwrap();
    let p = WasmPolicy::from_wasm(&wasm).unwrap();
    assert!(p.has_response_hook());

    let private = [std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))];
    let public = [std::net::IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))];
    let block = p.evaluate_response(&answered(&private));
    assert_eq!(block, crate::ResponseVerdict::Block, "사설 응답 → 차단");
    let pass = p.evaluate_response(&answered(&public));
    assert_eq!(pass, crate::ResponseVerdict::Pass);
    let empty = p.evaluate_response(&answered(&[]));
    assert_eq!(empty, crate::ResponseVerdict::Pass);

    let plain = WasmPolicy::from_wasm(&wat::parse_str(POLICY_WAT).unwrap()).unwrap();
    assert!(!plain.has_response_hook());

    let engine = crate::PolicyEngine::new(crate::RuleEngine::default(), vec![p, plain]);
    assert!(engine.has_response_hook());
    assert_eq!(
        engine.evaluate_response(&answered(&private)),
        crate::ResponseVerdict::Block
    );
}

fn answered(addrs: &[IpAddr]) -> ResponseInput<'static, impl Iterator<Item = IpAddr> + Clone + '_> {
    ResponseInput {
        qname: name("a.com"),
        qtype: 1,
        rcode: 0,
        addrs: addrs.iter().copied(),
    }
}

#[test]
fn a_plugin_sees_every_address_of_an_answer() {
    const FIND_WAT: &str = r#"
        (module
          (memory (export "memory") 1)
          (func (export "alloc") (param i32) (result i32) (i32.const 1024))
          (func (export "evaluate") (param i32 i32) (result i32) (i32.const 0))
          (func (export "on_response") (param $ptr i32) (param $len i32) (result i32)
            (local $at i32) (local $left i32)
            (local.set $left (i32.load8_u offset=6 (local.get $ptr)))
            (local.set $at (i32.add (i32.add (local.get $ptr) (i32.const 10))
                                    (i32.load16_u offset=8 (local.get $ptr))))
            (loop $next
              (if (local.get $left)
                (then
                  (if (i32.eq (i32.load8_u offset=1 (local.get $at)) (i32.const 10))
                    (then (return (i32.const 2))))
                  (local.set $at (i32.add (local.get $at) (i32.const 17)))
                  (local.set $left (i32.sub (local.get $left) (i32.const 1)))
                  (br $next))))
            (i32.const 0)))
    "#;
    let p = WasmPolicy::from_wasm(&wat::parse_str(FIND_WAT).unwrap()).unwrap();
    let public = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    for private_at in [0, 1, 15, 16, 254, 255, 256, 509, 510, 600] {
        let mut addrs = vec![public; 700];
        assert_eq!(
            p.evaluate_response(&answered(&addrs)),
            crate::ResponseVerdict::Pass
        );
        addrs[private_at] = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(
            p.evaluate_response(&answered(&addrs)),
            crate::ResponseVerdict::Block,
            "{private_at}번째 주소"
        );
    }
    assert_eq!(p.metrics().error_total, 0);
}

#[test]
fn an_answer_gets_the_fuel_of_one_call_however_many_it_takes() {
    const SLOW_WAT: &str = r#"
        (module
          (memory (export "memory") 1)
          (func (export "alloc") (param i32) (result i32) (i32.const 1024))
          (func (export "evaluate") (param i32 i32) (result i32) (i32.const 0))
          (func (export "on_response") (param i32 i32) (result i32) (local $n i32)
            (local.set $n (i32.const 5000))
            (loop $l (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
            (i32.const 0)))
    "#;
    let p = WasmPolicy::from_wasm(&wat::parse_str(SLOW_WAT).unwrap()).unwrap();
    let addrs = [IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)); 5_000];
    assert_eq!(
        p.evaluate_response(&answered(&addrs[..1])),
        crate::ResponseVerdict::Pass
    );
    assert_eq!(p.metrics().timeout_total, 0);
    assert_eq!(
        p.evaluate_response(&answered(&addrs)),
        crate::ResponseVerdict::Refuse
    );
    assert_eq!(p.metrics().timeout_total, 1);
}

const LENGTHS_WAT: &str = r#"
        (module
          (memory (export "memory") 1)
          (func (export "alloc") (param i32) (result i32) (i32.const 1024))
          (func (export "evaluate") (param $ptr i32) (param $len i32) (result i32)
            (if (i32.ne (local.get $len)
                        (i32.add (i32.const 36)
                          (i32.add (i32.load16_u offset=32 (local.get $ptr))
                                   (i32.load16_u offset=34 (local.get $ptr)))))
              (then (return (i32.const 3))))
            (if (i32.eq (i32.load8_u offset=36 (local.get $ptr)) (i32.const 92))
              (then (return (i32.const 2))))
            (if (i32.load16_u offset=34 (local.get $ptr))
              (then (return (i32.const 1))))
            (i32.const 0)))
    "#;

#[test]
fn every_name_reaches_the_plugins_whole() {
    let p = WasmPolicy::from_wasm(&wat::parse_str(LENGTHS_WAT).unwrap()).unwrap();
    assert_eq!(p.evaluate(&input("a.com", 1)), Action::Continue);
    assert_eq!(
        p.evaluate(&input("\\255ads.com", 1)),
        Action::Block,
        "UTF-8 이 아닌 이름도 이스케이프한 글로 넘겨야 합니다"
    );

    let longest = format!("{0}.{0}.{0}.{1}", "\\255".repeat(63), "\\255".repeat(61));
    assert_eq!(p.evaluate(&input(&longest, 1)), Action::Block);
    assert_eq!(p.metrics().error_total, 0);
}

#[test]
fn a_client_identifier_is_never_cut() {
    let p = WasmPolicy::from_wasm(&wat::parse_str(LENGTHS_WAT).unwrap()).unwrap();
    let with_id = |id: &'static str| PolicyInput {
        client_id: Some(id),
        ..input("a.com", 1)
    };
    let fits: &'static str = Box::leak("i".repeat(usize::from(u16::MAX)).into_boxed_str());
    let too_long: &'static str = Box::leak("i".repeat(usize::from(u16::MAX) + 1).into_boxed_str());
    assert_eq!(p.evaluate(&with_id(&fits[..300])), Action::Allow);
    assert_eq!(p.metrics().error_total, 0);
    assert_eq!(
        p.evaluate(&with_id(too_long)),
        Action::Refuse,
        "자른 ID 를 넘기지 않고 실패로 처리해야 합니다"
    );
    assert_eq!(p.metrics().error_total, 1);
}

#[test]
fn response_verdicts_only_a_query_can_have_are_errors() {
    const ALLOW_WAT: &str = r#"
        (module
          (memory (export "memory") 1)
          (func (export "alloc") (param i32) (result i32) (i32.const 1024))
          (func (export "evaluate") (param i32 i32) (result i32) (i32.const 1))
          (func (export "on_response") (param i32 i32) (result i32) (i32.const 1)))
    "#;
    let p = WasmPolicy::from_wasm(&wat::parse_str(ALLOW_WAT).unwrap()).unwrap();
    assert_eq!(p.evaluate(&input("a.com", 1)), Action::Allow);
    assert_eq!(
        p.evaluate_response(&answered(&[])),
        crate::ResponseVerdict::Refuse
    );
    assert_eq!(p.metrics().error_total, 1);
}

#[test]
fn queries_on_many_threads_share_one_plugin() {
    let p = WasmPolicy::from_wasm(&wat::parse_str(POLICY_WAT).unwrap()).unwrap();
    const THREADS: u64 = 16;
    const EACH: u64 = 200;
    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                for _ in 0..EACH / 2 {
                    assert_eq!(p.evaluate(&input("x.com", 1)), Action::Block);
                    assert_eq!(p.evaluate(&input("y.com", 1)), Action::Continue);
                }
            });
        }
    });
    let metrics = p.metrics();
    assert_eq!(metrics.eval_total, THREADS * EACH);
    assert_eq!(metrics.block_total, THREADS * EACH / 2);
    assert_eq!(metrics.error_total, 0);
}

#[test]
fn a_query_takes_any_seat_that_is_free() {
    let p = WasmPolicy::from_wasm(&wat::parse_str(POLICY_WAT).unwrap()).unwrap();
    std::thread::scope(|scope| {
        let (ask, asked) = std::sync::mpsc::channel::<()>();
        let (done, answered) = std::sync::mpsc::channel();
        let p = &p;
        scope.spawn(move || {
            while asked.recv().is_ok() {
                done.send(p.evaluate(&input("x.com", 1))).unwrap();
            }
        });
        for free in 0..p.seats.len() {
            let taken: Vec<_> = (0..p.seats.len())
                .filter(|&seat| seat != free)
                .map(|seat| p.seats[seat].0.lock_recover())
                .collect();
            ask.send(()).unwrap();
            let action = answered.recv_timeout(std::time::Duration::from_secs(10));
            drop(taken);
            assert_eq!(action, Ok(Action::Block), "{free}번 자리만 비었습니다");
        }
        drop(ask);
    });
}

fn allowing(suffix: &str) -> crate::RuleEngine {
    crate::RuleEngine::new(vec![crate::Rule {
        suffixes: vec![name(suffix).clone()],
        ..crate::Rule::new(Action::Allow)
    }])
    .unwrap()
}

#[test]
fn rule_allow_does_not_bypass_plugin_block() {
    let wasm = wat::parse_str(POLICY_WAT).unwrap();
    let plugin = WasmPolicy::from_wasm(&wasm).unwrap();
    let engine = crate::PolicyEngine::new(allowing("x.com"), vec![plugin]);
    assert_eq!(
        engine.evaluate(&input("x.com", 1)),
        Action::Block,
        "허용 규칙이 뒤의 보안 플러그인을 우회하지 못한다"
    );
    assert_eq!(
        engine.evaluate(&input("y.com", 1)),
        Action::Continue,
        "허용 규칙 미매칭 → Continue"
    );

    let wasm2 = wat::parse_str(POLICY_WAT).unwrap();
    let engine2 = crate::PolicyEngine::new(
        allowing("y.com"),
        vec![WasmPolicy::from_wasm(&wasm2).unwrap()],
    );
    assert_eq!(
        engine2.evaluate(&input("y.com", 1)),
        Action::Allow,
        "차단이 없으면 Allow 유지(이후 필터 면제)"
    );
}
