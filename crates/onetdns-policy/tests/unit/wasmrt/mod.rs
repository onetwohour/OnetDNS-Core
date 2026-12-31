use std::sync::Arc;

use onetdns_core::fuzz::Rng;
use onetdns_core::test_alloc::{held, kept, peak};

use super::*;

const HEADER: &[u8] = b"\0asm\x01\0\0\0";

fn leb(out: &mut Vec<u8>, mut n: u32) {
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    leb(out, payload.len() as u32);
    out.extend_from_slice(payload);
}

fn module_with_bodies(bodies: &[Vec<u8>]) -> Vec<u8> {
    let mut m = HEADER.to_vec();
    section(&mut m, 1, &[1, 0x60, 0, 0]);
    let mut funcs = Vec::new();
    leb(&mut funcs, bodies.len() as u32);
    funcs.resize(funcs.len() + bodies.len(), 0);
    section(&mut m, 3, &funcs);
    section(&mut m, 7, &[1, 1, b'f', 0, 0]);
    let mut code = Vec::new();
    leb(&mut code, bodies.len() as u32);
    for body in bodies {
        leb(&mut code, body.len() as u32 + 2);
        code.push(0);
        code.extend_from_slice(body);
        code.push(0x0b);
    }
    section(&mut m, 10, &code);
    m
}

fn parse(wat: &str) -> Arc<Module> {
    Arc::new(Module::parse(&wat::parse_str(wat).unwrap(), usize::MAX).unwrap())
}

fn run(wat: &str, args: &[Value]) -> Result<Vec<Value>, Error> {
    call(&parse(wat), args)
}

fn call(module: &Arc<Module>, args: &[Value]) -> Result<Vec<Value>, Error> {
    let image = Image::new(module, 1_000_000)?;
    let mut guest = image.guest();
    let mut call = image.call(&mut guest, 1_000_000)?;
    call.invoke(func(&image, "f"), args).map(<[Value]>::to_vec)
}

fn func(image: &Image, name: &str) -> u32 {
    let Some(Extern::Func(func)) = image.export(name) else {
        panic!("{name} 함수 export 가 없습니다");
    };
    func
}

fn kind(bytes: &[u8]) -> Option<ErrorKind> {
    Module::parse(bytes, usize::MAX).err().map(|e| e.kind())
}

#[test]
fn malformed_section_envelopes_are_rejected() {
    let mut duplicate = HEADER.to_vec();
    duplicate.extend_from_slice(&[1, 1, 0, 1, 1, 0]);
    assert_eq!(
        kind(&duplicate),
        Some(ErrorKind::Malformed),
        "중복 type section"
    );

    let mut trailing = HEADER.to_vec();
    trailing.extend_from_slice(&[1, 2, 0, 0]);
    assert_eq!(
        kind(&trailing),
        Some(ErrorKind::Malformed),
        "section 끝의 남는 바이트"
    );

    let mut unknown = HEADER.to_vec();
    unknown.extend_from_slice(&[14, 0]);
    assert_eq!(
        kind(&unknown),
        Some(ErrorKind::Malformed),
        "알 수 없는 section ID"
    );

    let mut after_end = HEADER.to_vec();
    after_end.extend_from_slice(&[1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0, 10, 5, 1, 3, 0, 0x0b, 0x01]);
    assert_eq!(
        kind(&after_end),
        Some(ErrorKind::Malformed),
        "함수 end 뒤의 opcode"
    );

    let mut no_end = HEADER.to_vec();
    no_end.extend_from_slice(&[1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0, 10, 4, 1, 2, 0, 0x01]);
    assert_eq!(
        kind(&no_end),
        Some(ErrorKind::Malformed),
        "함수 바깥 end 누락"
    );

    let two_elses = module_with_bodies(&[vec![0x41, 1, 0x04, 0x40, 0x05, 0x05, 0x0b]]);
    assert!(kind(&two_elses).is_some(), "if 하나에 else 두 개");

    assert_eq!(
        kind(b"not wasm at all"),
        Some(ErrorKind::Malformed),
        "magic 불일치"
    );
}

#[test]
fn module_semantics_are_checked_on_load() {
    let cases: &[(&[u8], &str)] = &[
        (
            &[
                1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0, 7, 9, 2, 1, b'x', 0, 0, 1, b'x', 0, 0, 10, 4, 1,
                2, 0, 0x0b,
            ],
            "중복 export 이름",
        ),
        (
            &[
                1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0, 7, 5, 1, 1, b'x', 0, 1, 10, 4, 1, 2, 0, 0x0b,
            ],
            "존재하지 않는 함수 export",
        ),
        (&[7, 5, 1, 1, b'm', 2, 0], "정의되지 않은 memory export"),
        (
            &[
                1, 5, 1, 0x60, 0, 1, 0x7f, 3, 2, 1, 0, 8, 1, 0, 10, 6, 1, 4, 0, 0x41, 0, 0x0b,
            ],
            "start 함수는 인자와 반환값이 없어야 함",
        ),
        (
            &[
                1, 5, 1, 0x60, 0, 1, 0x7f, 3, 2, 1, 0, 5, 3, 1, 0, 1, 10, 6, 1, 4, 0, 0x3f, 1, 0x0b,
            ],
            "없는 memory 1 의 memory.size",
        ),
    ];
    for (body, what) in cases {
        let mut m = HEADER.to_vec();
        m.extend_from_slice(body);
        assert_eq!(kind(&m), Some(ErrorKind::Invalid), "{what}");
    }
    let mut mutability = HEADER.to_vec();
    mutability.extend_from_slice(&[6, 6, 1, 0x7f, 2, 0x41, 0, 0x0b]);
    assert_eq!(
        kind(&mutability),
        Some(ErrorKind::Malformed),
        "global mutability 는 0 또는 1"
    );
}

#[test]
fn a_type_with_two_supertypes_is_rejected() {
    let sub = |supers: &[u8]| {
        let mut payload = vec![
            3,
            0x50,
            0,
            0x5f,
            0,
            0x50,
            0,
            0x5f,
            0,
            0x50,
            supers.len() as u8,
        ];
        payload.extend_from_slice(supers);
        payload.extend_from_slice(&[0x5f, 0]);
        let mut m = HEADER.to_vec();
        section(&mut m, 1, &payload);
        m
    };
    assert!(
        Module::parse(&sub(&[0]), usize::MAX).is_ok(),
        "상위 타입 하나는 유효합니다"
    );
    assert!(
        Module::parse(&sub(&[0, 1]), usize::MAX).is_err(),
        "상위 타입 두 개"
    );
}

#[test]
fn a_translated_module_stays_within_its_memory() {
    let body: Vec<u8> = [0x41, 0, 0x1a].repeat(10_000);
    let one = module_with_bodies(&[body.clone()]);
    let two = module_with_bodies(&[body.clone(), body]);
    let room = 2 * 20_000 * std::mem::size_of::<op::Op>() * 3 / 4;
    assert!(Module::parse(&one, room).is_ok());
    assert_eq!(
        Module::parse(&two, room).err().map(|e| e.kind()),
        Some(ErrorKind::Limit),
        "함수 둘의 합이 메모리를 넘습니다"
    );
    assert!(Module::parse(&two, usize::MAX).is_ok());
}

#[test]
fn a_loaded_module_counts_what_it_holds() {
    const ITEMS: usize = 5_000;
    let many = |item: &dyn Fn(usize) -> String| -> String {
        let items: String = (0..ITEMS).map(item).collect();
        format!("(module (memory 200) (func $f) {items})")
    };
    let wats = [
        many(&|_| "(func)".into()),
        many(&|_| "(func (drop (i32.const 1)))".into()),
        many(&|i| format!(r#"(export "e{i}" (func $f))"#)),
        many(&|_| "(global i64 (i64.const 1))".into()),
        many(&|_| "(table 2 funcref)".into()),
        many(&|_| "(elem funcref (ref.func $f) (ref.func $f))".into()),
        many(&|_| "(elem func $f $f $f $f)".into()),
        many(&|i| format!(r#"(data (i32.const {}) "0123456789")"#, i * 2_000)),
        many(&|_| "(memory 1)".into()),
        many(&|_| "(tag)".into()),
        "(module (type $s (struct (field i64 i64))) (type $a (array i8))".to_string()
            + &r#"(global (ref $s) (struct.new $s (i64.const 1) (i64.const 2)))
                  (global (ref $a) (array.new_fixed $a 2 (i32.const 1) (i32.const 2)))"#
                .repeat(ITEMS)
            + ")",
    ];
    for wat in wats {
        let wasm = wat::parse_str(&wat).unwrap();
        let shown = &wat[..60];
        Module::parse(&wasm, usize::MAX).unwrap();
        let parsed = kept(|| Module::parse(&wasm, usize::MAX).unwrap());
        let module = Arc::new(Module::parse(&wasm, usize::MAX).unwrap());
        let counted = module.bytes();
        assert!((parsed..=2 * parsed).contains(&counted), "{shown}");
        assert!(Module::parse(&wasm, counted).is_ok(), "{shown}");
        assert!(Module::parse(&wasm, counted - 1).is_err(), "{shown}");
        assert_eq!(module.funcs.capacity(), module.funcs.len(), "{shown}");

        let made = kept(|| Image::new(&module, 10_000_000).unwrap());
        let image = Image::new(&module, 10_000_000).unwrap();
        assert_eq!(image.bytes(), made, "{shown}");
        let copied = kept(|| image.guest());
        assert_eq!(image.guest().bytes(), copied, "{shown}");
    }
}

#[test]
fn a_module_pays_for_its_types_before_it_defines_them() {
    for (first, body) in [
        (1, "(type (struct (field F)))"),
        (10, "(type (func (param F)))"),
    ] {
        let types: String = (first..first + 9)
            .map(|seed| {
                let mut rng = Rng::new(seed);
                let members = (0..1_000).map(|_| ["i32 ", "i64 ", "f32 ", "f64 "][rng.below(4)]);
                body.replace('F', &members.collect::<String>())
            })
            .collect();
        let wasm = wat::parse_str(format!("(module {types})")).unwrap();
        let parse = |room| Module::parse(&wasm, room);
        let first_kept = kept(|| parse(usize::MAX).unwrap());
        let counted = parse(usize::MAX).unwrap().bytes();
        assert!(first_kept <= counted, "{body}: {first_kept} > {counted}");
        assert!(parse(counted).is_ok(), "{body}");
        assert!(parse(counted - 1).is_err(), "{body}");
    }
}

#[test]
fn a_type_pays_for_each_of_its_supertypes() {
    const DEEP: usize = 60;
    let below = |parent: usize| {
        let chain: String = (0..DEEP)
            .map(|above| format!("(type (sub {above} (func)))"))
            .collect();
        let types = format!("(type (sub {parent} (func)))").repeat(1_000);
        parse(&format!("(module (type (sub (func))) {chain} {types})")).bytes()
    };
    let link = size_of::<types::TypeId>();
    assert_eq!(below(DEEP) - below(DEEP - 50), 1_000 * 50 * link);
}

#[test]
fn a_count_that_the_file_cannot_hold_is_refused_before_it_is_paid_for() {
    let mut m = HEADER.to_vec();
    section(&mut m, 1, &[1, 0x60, 0, 0]);
    let mut funcs = Vec::new();
    leb(&mut funcs, 4_000);
    funcs.push(0);
    section(&mut m, 3, &funcs);
    let refused = Module::parse(&m, 8_000).err().map(|error| error.kind());
    assert_eq!(refused, Some(ErrorKind::Malformed));
}

#[test]
fn a_guest_counts_the_room_that_a_call_grew() {
    let module = parse(
        r#"(module (type $a (array i8)) (type $s (struct (field i64))) (memory 4)
            (func $deep (param i32)
              (if (local.get 0)
                (then (call $deep (i32.sub (local.get 0) (i32.const 1))))))
            (func (export "f")
              (i32.store (i32.const 5000) (i32.const 1))
              (drop (array.new_default $a (i32.const 1000)))
              (drop (struct.new $s (i64.const 1)))
              (call $deep (i32.const 100))))"#,
    );
    let image = Image::new(&module, 10_000).unwrap();
    let used = || {
        let mut guest = image.guest();
        let mut call = image.call(&mut guest, 10_000).unwrap();
        call.invoke(func(&image, "f"), &[]).unwrap();
        drop(call);
        guest
    };
    assert_eq!(used().bytes(), kept(used));
}

#[test]
fn each_instance_exports_its_own() {
    let mut store = Store::new(1_000);
    for n in [1, 2] {
        let module = parse(&format!(
            r#"(module (global (export "g") i32 (i32.const {n}))
                (func (export "f") (result i32) (global.get 0)))"#
        ));
        let instance = store.instantiate(&module, &[]).unwrap();
        let exports = ["f", "g"].map(|name| store.export(instance, name));
        let [Some(Extern::Func(f)), Some(Extern::Global(g))] = exports else {
            panic!("{exports:?}");
        };
        assert_eq!(store.invoke(f, &[]).unwrap(), [Value::I32(n)]);
        assert_eq!(store.global_value(g), Value::I32(n));
    }
}

#[test]
fn an_instruction_is_two_words() {
    assert_eq!(std::mem::size_of::<op::Op>(), 16);
}

#[test]
fn deep_nesting_does_not_use_the_host_stack() {
    let depth = 200_000;
    let mut body = [0x02, 0x40].repeat(depth);
    body.resize(body.len() + depth, 0x0b);
    let module = Arc::new(Module::parse(&module_with_bodies(&[body]), usize::MAX).unwrap());
    assert_eq!(call(&module, &[]).unwrap(), vec![]);
}

#[test]
fn locals_per_function_are_bounded() {
    let module = |n: u32| {
        let mut m = HEADER.to_vec();
        section(&mut m, 1, &[1, 0x60, 0, 0]);
        section(&mut m, 3, &[1, 0]);
        let mut body = vec![1];
        leb(&mut body, n);
        body.extend_from_slice(&[0x7f, 0x0b]);
        let mut code = vec![1];
        leb(&mut code, body.len() as u32);
        code.extend_from_slice(&body);
        section(&mut m, 10, &code);
        m
    };
    assert!(Module::parse(&module(50_000), usize::MAX).is_ok());
    assert!(Module::parse(&module(50_001), usize::MAX).is_err());
}

#[test]
fn imports_are_rejected() {
    let module = parse(r#"(module (import "env" "f" (func)))"#);
    let err = Image::new(&module, 1_000).err().unwrap();
    assert_eq!(err.kind(), ErrorKind::Link);
    assert_eq!(err.message(), "WASM imports are not supported");
}

#[test]
fn a_call_holds_no_more_memory_than_its_fuel_pays_for() {
    const FUEL: u64 = 100_000;
    let wats = [
        r#"(module (func $f (export "f") (call $f)))"#,
        r#"(module (func $f (export "f") (local i64 i64 i64 i64 i64 i64 i64) (call $f)))"#,
        r#"(module (func $f (export "f") (param i64) (result i64)
            (i64.const 1) (i64.const 2) (i64.const 3) (call $f) (drop) (drop)))"#,
        r#"(module (type $s (struct)) (func (export "f")
            (loop $l (drop (struct.new_default $s)) (br $l))))"#,
        r#"(module (type $s (struct (field i64 i64 i64))) (func (export "f")
            (loop $l (drop (struct.new_default $s)) (br $l))))"#,
        r#"(module (type $a (array i8)) (func (export "f")
            (loop $l (drop (array.new_default $a (i32.const 63))) (br $l))))"#,
        r#"(module (type $a (array funcref)) (func (export "f")
            (loop $l (drop (array.new_default $a (i32.const 1000))) (br $l))))"#,
        r#"(module (memory 0) (func (export "f")
            (loop $l (drop (memory.grow (i32.const 1))) (br $l))))"#,
        r#"(module (memory 100) (func (export "f") (local i32)
            (loop $l (i32.store (local.get 0) (i32.const 1))
              (local.set 0 (i32.add (local.get 0) (i32.const 4096))) (br $l))))"#,
        r#"(module (table 1 funcref) (func (export "f")
            (loop $l (drop (table.grow (ref.null func) (i32.const 100))) (br $l))))"#,
        r#"(module (tag $e (param i64)) (func (export "f")
            (loop $l (block $h (result i64)
              (try_table (catch $e $h) (throw $e (i64.const 1))) (unreachable)) (drop) (br $l))))"#,
    ];
    for wat in wats {
        let image = Image::new(&parse(wat), FUEL).unwrap();
        let f = func(&image, "f");
        let mut guest = image.guest();
        let mut call = image.call(&mut guest, FUEL).unwrap();
        let args: &[Value] = if wat.contains("(param i64) (result") {
            &[Value::I64(0)]
        } else {
            &[]
        };
        let held = peak(|| {
            let failed = call.invoke(f, args).unwrap_err().kind();
            assert_eq!(failed, ErrorKind::OutOfFuel, "{wat}");
        });
        assert!(
            held <= FUEL as usize * crate::wasm::BYTES_PER_FUEL,
            "{held} 바이트를 쥐었습니다: {wat}"
        );
    }
}

#[test]
fn a_guest_holds_no_more_after_many_calls() {
    let module = parse(
        r#"(module (type $s (struct (field i64 i64))) (type $a (array i8)) (memory 4)
            (func (export "f")
              (i32.store (i32.const 5000) (i32.const 1))
              (i32.store (i32.const 9000) (i32.const 1))
              (drop (array.new_default $a (i32.const 100)))
              (drop (struct.new_default $s))))"#,
    );
    let image = Image::new(&module, 1_000).unwrap();
    let mut guest = image.guest();
    let mut run = |times| {
        for _ in 0..times {
            let mut call = image.call(&mut guest, 1_000).unwrap();
            call.invoke(func(&image, "f"), &[]).unwrap();
        }
        held()
    };
    assert_eq!(run(1), run(100));
}

#[test]
fn an_instruction_pays_for_every_byte_it_touches() {
    const N: usize = 60_000;
    let regions = "(try_table (nop))".repeat(1_000);
    let twice = |types: &str, setup: &str, work: &str| {
        format!(
            r#"(module {types} (func (export "f") (local $a (ref null $a)) {setup} {work} {work}))"#
        )
    };
    let array = "(local.set $a (array.new_default $a (i32.const 60000)))";
    let bytes = "(type $a (array (mut i8)))";
    let cases = [
        (
            twice(
                &format!("{bytes} (memory 1)"),
                "",
                "(memory.fill (i32.const 0) (i32.const 1) (i32.const 60000))",
            ),
            3 * N,
        ),
        (
            twice(
                &format!("{bytes} (memory 2)"),
                "",
                "(memory.copy (i32.const 0) (i32.const 65536) (i32.const 60000))",
            ),
            3 * N,
        ),
        (
            twice(
                bytes,
                array,
                "(array.fill $a (local.get $a) (i32.const 0) (i32.const 1) (i32.const 60000))",
            ),
            3 * N,
        ),
        (
            twice(
                bytes,
                array,
                "(array.copy $a $a (local.get $a) (i32.const 0) (local.get $a) (i32.const 0) (i32.const 60000))",
            ),
            3 * N,
        ),
        (
            r#"(module (table 60000 funcref) (func (export "f")
                (table.set (i32.const 0) (ref.null func))))"#
                .into(),
            N,
        ),
        (
            format!(
                r#"(module (tag $e) (func (export "f")
                    (block $skip (br $skip) {regions})
                    (block $h (try_table (catch $e $h) (throw $e)))))"#
            ),
            1_000 * size_of::<crate::wasmrt::op::TryRegion>(),
        ),
    ];
    for (wat, touched) in cases {
        let image = Image::new(&parse(&wat), 1_000_000).unwrap();
        let mut guest = image.guest();
        let mut call = image.call(&mut guest, 1_000_000).unwrap();
        call.invoke(func(&image, "f"), &[]).unwrap();
        let paid = 1_000_000 - call.fuel();
        assert!(
            paid >= touched as u64 / 64,
            "{touched} 바이트에 {paid}: {}",
            &wat[..wat.len().min(200)]
        );
    }
}

#[test]
fn a_table_jump_takes_its_target_or_the_default() {
    let wat = r#"(module (func (export "f") (param i32) (result i32)
        (block $d (block $c (block $b (block $a
          (br_table $a $b $c $d (local.get 0)))
          (return (i32.const 10))) (return (i32.const 11))) (return (i32.const 12)))
        (i32.const 13)))"#;
    for (index, target) in [(0, 10), (1, 11), (2, 12), (3, 13), (4, 13), (-1, 13)] {
        let taken = run(wat, &[Value::I32(index)]).unwrap();
        assert_eq!(taken, [Value::I32(target)], "{index}");
    }
}

#[test]
fn a_tail_call_goes_no_deeper() {
    let tail = parse(r#"(module (func $f (export "f") (return_call $f)))"#);
    let image = Image::new(&tail, 0).unwrap();
    let mut guest = image.guest();
    let mut call = image.call(&mut guest, 1_000_000).unwrap();
    let held = peak(|| {
        let failed = call.invoke(func(&image, "f"), &[]).unwrap_err().kind();
        assert_eq!(failed, ErrorKind::OutOfFuel);
    });
    assert!(held < 4096, "꼬리 호출이 {held} 바이트를 쥐었습니다");
}

#[test]
fn fuel_runs_out_in_an_endless_loop() {
    let wat = r#"(module (func (export "f") (loop $l (br $l))))"#;
    assert_eq!(run(wat, &[]).unwrap_err().kind(), ErrorKind::OutOfFuel);
}

#[test]
fn growing_past_a_limit_answers_minus_one() {
    let grow = r#"(module (memory 1 2) (func (export "f") (result i32)
        (drop (memory.grow (i32.const 1)))
        (memory.grow (i32.const 1))))"#;
    assert_eq!(
        run(grow, &[]).unwrap(),
        vec![Value::I32(-1)],
        "모듈이 적은 최댓값"
    );

    let grow64 = r#"(module (memory i64 0) (func (export "f") (result i64)
        (memory.grow (i64.const 0x1_0000_0000_0000))))"#;
    assert_eq!(
        run(grow64, &[]).unwrap(),
        vec![Value::I64(-1)],
        "2^48 페이지의 바이트 수는 u64 를 넘습니다"
    );

    let table = r#"(module (table 1 funcref) (func (export "f") (result i32)
        (table.grow (ref.null func) (i32.const -1))))"#;
    assert_eq!(
        run(table, &[]).unwrap(),
        vec![Value::I32(-1)],
        "표의 크기는 32비트를 넘지 않습니다"
    );
}

#[test]
fn a_grow_the_fuel_cannot_pay_for_answers_minus_one() {
    let module = parse(
        r#"(module (memory 0) (table 0 funcref)
            (func (export "memory") (result i32) (memory.grow (i32.const 256)))
            (func (export "table") (result i32)
              (table.grow (ref.null func) (i32.const 64000))))"#,
    );
    let image = Image::new(&module, 0).unwrap();
    for name in ["memory", "table"] {
        let grow = |fuel| {
            let mut guest = image.guest();
            let mut call = image.call(&mut guest, fuel).unwrap();
            let grown = call.invoke(func(&image, name), &[]).unwrap()[0];
            (grown, fuel - call.fuel())
        };
        let (grown, paid) = grow(1_000_000);
        assert_eq!(grown, Value::I32(0), "{name}");
        assert_eq!(grow(paid).0, Value::I32(0), "{name}");
        let (refused, spent) = grow(paid / 2);
        assert_eq!(refused, Value::I32(-1), "{name}");
        assert!(spent < 10, "{name}: 거절한 grow 는 값을 치르지 않습니다");
    }
}

#[test]
fn a_call_leaves_nothing_for_the_next_one() {
    let module = parse(
        r#"(module
          (type $s (struct (field (mut i32))))
          (memory (export "memory") 1) (memory 1 5)
          (global $g (mut i32) (i32.const 5))
          (global $kept (mut (ref null $s)) (struct.new $s (i32.const 7)))
          (table $t 2 4 funcref)
          (data $d "\2a") (elem $e func $one)
          (func $one (result i32) (i32.const 1))
          (func (export "f") (result i32)
            (local $seen i32)
            (local.set $seen (global.get $g))
            (local.set $seen (i32.add (i32.mul (local.get $seen) (i32.const 10))
                                      (i32.load8_u (i32.const 5000))))
            (local.set $seen (i32.add (i32.mul (local.get $seen) (i32.const 10))
                                      (memory.size 1)))
            (local.set $seen (i32.add (i32.mul (local.get $seen) (i32.const 10))
                                      (struct.get $s 0 (global.get $kept))))
            (local.set $seen (i32.add (i32.mul (local.get $seen) (i32.const 10))
                                      (ref.is_null (table.get $t (i32.const 1)))))
            (local.set $seen (i32.add (i32.mul (local.get $seen) (i32.const 10))
                                      (table.size $t)))
            (memory.init $d (i32.const 5000) (i32.const 0) (i32.const 1))
            (data.drop $d)
            (table.init $t $e (i32.const 1) (i32.const 0) (i32.const 1))
            (elem.drop $e)
            (global.set $g (i32.const 6))
            (struct.set $s 0 (global.get $kept) (i32.const 8))
            (drop (memory.grow 1 (i32.const 1)))
            (i32.store 1 (i32.const 65536) (i32.const 1))
            (drop (table.grow $t (ref.null func) (i32.const 1)))
            (local.get $seen)))"#,
    );
    let image = Image::new(&module, 1_000).unwrap();
    let mut guest = image.guest();
    for _ in 0..3 {
        let mut call = image.call(&mut guest, 10_000).unwrap();
        let seen = call.invoke(func(&image, "f"), &[]).unwrap();
        assert_eq!(seen, [Value::I32(501_712)]);
    }
    for fuel in 0..200 {
        let _ = image
            .call(&mut guest, fuel)
            .and_then(|mut call| call.invoke(func(&image, "f"), &[]).map(|_| ()));
        let mut call = image.call(&mut guest, 10_000).unwrap();
        let seen = call.invoke(func(&image, "f"), &[]).unwrap();
        assert_eq!(
            seen,
            [Value::I32(501_712)],
            "fuel {fuel} 에서 멈춘 호출이 상태를 남겼습니다"
        );
    }
}

const MEMORY_CALLS: &str = r#"(module (memory (export "memory") 2 2)
  (data (i32.const 4090) "0123456789abcdef")
  (data $passive "the quick brown fox jumps over the lazy dog")
  (func (export "fill") (param i32 i32 i32)
    (memory.fill (local.get 0) (local.get 1) (local.get 2)))
  (func (export "copy") (param i32 i32 i32)
    (memory.copy (local.get 0) (local.get 1) (local.get 2)))
  (func (export "init") (param i32 i32 i32)
    (memory.init $passive (local.get 0) (local.get 1) (local.get 2)))
  (func (export "store") (param i32 i64)
    (i64.store (local.get 0) (local.get 1)))
  (func (export "store16") (param i32 i32)
    (i32.store16 (local.get 0) (local.get 1)))
  (func (export "load") (param i32) (result i64)
    (i64.load (local.get 0)))
  (func (export "load8") (param i32) (result i32)
    (i32.load8_s (local.get 0))))"#;

#[test]
fn paged_memory_behaves_like_flat_memory() {
    const SIZE: usize = 2 * 65_536;
    let module = parse(MEMORY_CALLS);
    let passive = b"the quick brown fox jumps over the lazy dog";
    let mut start = vec![0u8; SIZE];
    start[4090..4106].copy_from_slice(b"0123456789abcdef");
    let image = Image::new(&module, 10_000).unwrap();
    let mut guest = image.guest();
    let mut rng = Rng::new(4096);
    let near = |rng: &mut Rng| match rng.below(8) {
        0 => rng.below(SIZE + 20),
        _ => (rng.below(5) * 4096 + SIZE * rng.below(2) + 20).saturating_sub(rng.below(40)),
    };
    for round in 0..200 {
        let mut flat = start.clone();
        let mut call = image.call(&mut guest, 10_000_000).unwrap();
        for _ in 0..40 {
            let (d, s) = (near(&mut rng), near(&mut rng));
            let n = [0, 1, 9, 4096, 9000][rng.below(5)];
            let at = |n: usize| Value::I32(n as i32);
            let fits = |from: usize, n: usize, len: usize| from + n <= len;
            let word = rng.next_u64();
            let mut answer = None;
            let (name, args, ok) = match rng.below(7) {
                0 => (
                    "fill",
                    vec![at(d), at(word as u8 as usize), at(n)],
                    fits(d, n, SIZE),
                ),
                1 => (
                    "copy",
                    vec![at(d), at(s), at(n)],
                    fits(d, n, SIZE) && fits(s, n, SIZE),
                ),
                2 => {
                    let (from, n) = (rng.below(50), rng.below(50));
                    let ok = fits(from, n, passive.len()) && fits(d, n, SIZE);
                    if ok {
                        flat[d..d + n].copy_from_slice(&passive[from..from + n]);
                    }
                    ("init", vec![at(d), at(from), at(n)], ok)
                }
                3 => (
                    "store",
                    vec![at(d), Value::I64(word as i64)],
                    fits(d, 8, SIZE),
                ),
                4 => (
                    "store16",
                    vec![at(d), Value::I32(word as i32)],
                    fits(d, 2, SIZE),
                ),
                5 => {
                    let ok = fits(d, 8, SIZE);
                    answer = ok.then(|| {
                        Value::I64(i64::from_le_bytes(flat[d..d + 8].try_into().unwrap()))
                    });
                    ("load", vec![at(d)], ok)
                }
                _ => {
                    answer = flat.get(d).map(|byte| Value::I32(i32::from(*byte as i8)));
                    ("load8", vec![at(d)], fits(d, 1, SIZE))
                }
            };
            match name {
                "fill" if ok => flat[d..d + n].fill(word as u8),
                "copy" if ok => flat.copy_within(s..s + n, d),
                "store" if ok => flat[d..d + 8].copy_from_slice(&word.to_le_bytes()),
                "store16" if ok => {
                    flat[d..d + 2].copy_from_slice(&(word as u16).to_le_bytes());
                }
                _ => {}
            }
            match call.invoke(func(&image, name), &args) {
                Ok(results) => {
                    assert!(ok, "{name} {args:?} 가 범위를 벗어났는데 통과했습니다");
                    assert_eq!(results.first().copied(), answer, "{name} {args:?}");
                }
                Err(error) => {
                    assert!(!ok, "{name} {args:?}: {error}");
                    assert_eq!(error.kind(), ErrorKind::Trap);
                }
            }
        }
        for at in (0..SIZE).step_by(4096) {
            let page = call.read::<4096>(0, at as u64).unwrap();
            assert!(page[..] == flat[at..at + 4096], "{round}: {at} 의 페이지");
        }
    }
}

#[test]
fn out_of_bounds_load_traps() {
    let wat = r#"(module (memory 1) (func (export "f") (result i32) (i32.load (i32.const -1))))"#;
    assert_eq!(run(wat, &[]).unwrap_err().kind(), ErrorKind::Trap);
}

#[test]
fn signed_division_overflow_traps() {
    let i32 = r#"(module (func (export "f") (result i32)
        (i32.div_s (i32.const -2147483648) (i32.const -1))))"#;
    let i64 = r#"(module (func (export "f") (result i64)
        (i64.div_s (i64.const -9223372036854775808) (i64.const -1))))"#;
    assert_eq!(run(i32, &[]).unwrap_err().kind(), ErrorKind::Trap);
    assert_eq!(run(i64, &[]).unwrap_err().kind(), ErrorKind::Trap);
}

#[test]
fn call_indirect_checks_the_function_type() {
    let wat = r#"(module
        (type $t (func (result i32)))
        (type $other (func (param f32) (result i64)))
        (table 3 funcref) (elem (i32.const 0) $a $b $c)
        (func $a (result i32) (i32.const 11))
        (func $b (result i32) (i32.const 22))
        (func $c (type $other) (i64.const 7))
        (func (export "f") (param i32) (result i32) (call_indirect (type $t) (local.get 0))))"#;
    assert_eq!(run(wat, &[Value::I32(1)]).unwrap(), vec![Value::I32(22)]);
    assert_eq!(run(wat, &[Value::I32(0)]).unwrap(), vec![Value::I32(11)]);
    assert_eq!(
        run(wat, &[Value::I32(2)]).unwrap_err().kind(),
        ErrorKind::Trap,
        "다른 타입"
    );
    assert_eq!(
        run(wat, &[Value::I32(3)]).unwrap_err().kind(),
        ErrorKind::Trap,
        "범위 밖"
    );
}

#[test]
fn call_indirect_reads_the_table_index_as_leb128() {
    let mut wasm = HEADER.to_vec();
    wasm.extend_from_slice(&[1, 5, 1, 0x60, 0, 1, 0x7f]);
    wasm.extend_from_slice(&[3, 3, 2, 0, 0]);
    wasm.extend_from_slice(&[4, 4, 1, 0x70, 0, 1]);
    wasm.extend_from_slice(&[7, 5, 1, 1, b'f', 0, 1]);
    wasm.extend_from_slice(&[9, 7, 1, 0, 0x41, 0, 0x0b, 1, 0]);
    wasm.extend_from_slice(&[10, 15, 2, 4, 0, 0x41, 7, 0x0b]);
    wasm.extend_from_slice(&[8, 0, 0x41, 0, 0x11, 0, 0x80, 0, 0x0b]);
    let module =
        Arc::new(Module::parse(&wasm, usize::MAX).expect("두 바이트 테이블 번호도 0 입니다"));
    assert_eq!(call(&module, &[]).unwrap(), vec![Value::I32(7)]);
}
