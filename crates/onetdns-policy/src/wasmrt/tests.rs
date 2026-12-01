use std::sync::Arc;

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

/// A module of `() -> ()` functions with these bodies, each without locals or its final end.
/// The first is exported as `f`.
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
    Arc::new(Module::parse(&wat::parse_str(wat).unwrap()).unwrap())
}

/// Calls export `f` under the limits of a policy call.
fn run(wat: &str, args: &[Value]) -> Result<Vec<Value>, Error> {
    call(&parse(wat), args)
}

fn call(module: &Arc<Module>, args: &[Value]) -> Result<Vec<Value>, Error> {
    let mut store = Store::new(policy_limits(1_000_000, 2 << 20));
    let inst = store.instantiate(module, &[])?;
    let Some(Extern::Func(f)) = store.export(inst, "f") else {
        panic!("f 함수 export 가 없습니다");
    };
    store.invoke(f, args)
}

fn kind(bytes: &[u8]) -> Option<ErrorKind> {
    Module::parse(bytes).err().map(|e| e.kind())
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
/// The text format cannot write this, so the official scripts never reach the binary check.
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
        Module::parse(&sub(&[0])).is_ok(),
        "상위 타입 하나는 유효합니다"
    );
    assert!(Module::parse(&sub(&[0, 1])).is_err(), "상위 타입 두 개");
}

#[test]
/// Ops are larger than the bytes they come from, so the module-wide count caps decoding memory.
fn translated_op_count_is_bounded_per_module() {
    let body: Vec<u8> = [0x41, 0, 0x1a].repeat(600_000);
    assert!(Module::parse(&module_with_bodies(&[body.clone()])).is_ok());
    assert_eq!(
        kind(&module_with_bodies(&[body.clone(), body])),
        Some(ErrorKind::Limit),
        "함수 둘의 합이 상한을 넘습니다"
    );
}

#[test]
/// Neither the validator nor the interpreter recurses on nesting.
fn deep_nesting_does_not_use_the_host_stack() {
    let depth = 200_000;
    let mut body = [0x02, 0x40].repeat(depth);
    body.resize(body.len() + depth, 0x0b);
    let module = Arc::new(Module::parse(&module_with_bodies(&[body])).unwrap());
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
    assert!(Module::parse(&module(50_000)).is_ok());
    assert!(Module::parse(&module(50_001)).is_err());
}

#[test]
fn imports_are_rejected() {
    let module = parse(r#"(module (import "env" "f" (func)))"#);
    let err = Instance::instantiate(&module, 1_000, 2 << 20).err();
    assert_eq!(err.as_deref(), Some("WASM imports are not supported"));
}

#[test]
fn value_stack_is_bounded() {
    let mut wat = String::from("(module (func (export \"f\")");
    wat.push_str(&" i32.const 0".repeat(70_000));
    wat.push_str(&" drop".repeat(70_000));
    wat.push_str("))");
    assert_eq!(run(&wat, &[]).unwrap_err().kind(), ErrorKind::Exhausted);
}

#[test]
fn call_depth_is_bounded() {
    let wat = r#"(module (func $f (export "f") (call $f)))"#;
    assert_eq!(run(wat, &[]).unwrap_err().kind(), ErrorKind::Exhausted);
    let tail = r#"(module (func $f (export "f") (return_call $f)))"#;
    assert_eq!(
        run(tail, &[]).unwrap_err().kind(),
        ErrorKind::OutOfFuel,
        "꼬리 호출은 깊어지지 않습니다"
    );
}

#[test]
fn fuel_runs_out_in_an_endless_loop() {
    let wat = r#"(module (func (export "f") (loop $l (br $l))))"#;
    assert_eq!(run(wat, &[]).unwrap_err().kind(), ErrorKind::OutOfFuel);
}

#[test]
fn guest_allocations_stay_within_the_limits() {
    let gc = r#"(module (type $a (array (mut i8)))
        (func (export "f") (loop $l (drop (array.new_default $a (i32.const 65536))) (br $l))))"#;
    assert_eq!(run(gc, &[]).unwrap_err().kind(), ErrorKind::Limit, "GC 힙");

    let grow = r#"(module (memory 1) (func (export "f") (result i32)
        (drop (memory.grow (i32.const 31)))
        (memory.grow (i32.const 1))))"#;
    assert_eq!(
        run(grow, &[]).unwrap(),
        vec![Value::I32(-1)],
        "선형 메모리 2 MiB"
    );

    let grow64 = r#"(module (memory i64 0) (func (export "f") (result i64)
        (memory.grow (i64.const 0x1_0000_0000_0000))))"#;
    assert_eq!(
        run(grow64, &[]).unwrap(),
        vec![Value::I64(-1)],
        "2^48 페이지의 바이트 수는 u64 를 넘습니다"
    );

    let table = r#"(module (table 1 funcref) (func (export "f") (result i32)
        (table.grow (ref.null func) (i32.const 65536))))"#;
    assert_eq!(
        run(table, &[]).unwrap(),
        vec![Value::I32(-1)],
        "테이블 원소"
    );
}

#[test]
fn growing_pays_fuel_for_what_it_zeroes() {
    let module = parse(
        r#"(module (memory 0) (table 0 funcref) (func (export "f") (result i32)
        (drop (table.grow (ref.null func) (i32.const 6400)))
        (memory.grow (i32.const 2))))"#,
    );
    let grow = |fuel| {
        let mut store = Store::new(policy_limits(fuel, 2 << 20));
        let inst = store.instantiate(&module, &[]).unwrap();
        let Some(Extern::Func(f)) = store.export(inst, "f") else {
            panic!("f 함수 export 가 없습니다");
        };
        (store.invoke(f, &[]), store.fuel_remaining())
    };
    let (result, left) = grow(1_000_000);
    assert_eq!(result.unwrap(), vec![Value::I32(0)]);
    assert!(
        1_000_000 - left >= 2 * 65_536 / 64 + 6_400 / 64,
        "늘린 만큼 채운 0에 fuel 을 매겨야 합니다"
    );
    assert_eq!(
        grow(1_000).0.unwrap_err().kind(),
        ErrorKind::OutOfFuel,
        "fuel 이 모자라면 -1 이 아니라 trap 이어야 합니다"
    );

    let refused = r#"(module (memory 0) (func (export "f") (result i32)
        (memory.grow (i32.const 33))))"#;
    let mut store = Store::new(policy_limits(10, 2 << 20));
    let inst = store.instantiate(&parse(refused), &[]).unwrap();
    let Some(Extern::Func(f)) = store.export(inst, "f") else {
        panic!("f 함수 export 가 없습니다");
    };
    assert_eq!(
        store.invoke(f, &[]).unwrap(),
        vec![Value::I32(-1)],
        "한도가 거절한 grow 는 fuel 과 무관하게 -1 입니다"
    );
}

#[test]
/// One query must not see what the guest wrote during another.
fn a_reused_store_starts_from_zeroed_memory() {
    let module = parse(r#"(module (memory (export "memory") 1))"#);
    let mut first = Instance::instantiate(&module, 1_000, 2 << 20).unwrap();
    first.write_mem(1000, &[0xaa; 16]).unwrap();
    let state = first.into_state();
    assert!(state.memory_capacity() >= 65_536);
    let second = Instance::instantiate_with(&module, 1_000, 2 << 20, state).unwrap();
    assert_eq!(second.read_mem(1000, 16).unwrap(), vec![0; 16]);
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
/// Compilers that know reference types write the table index as a two-byte LEB128 zero.
fn call_indirect_reads_the_table_index_as_leb128() {
    let mut wasm = HEADER.to_vec();
    wasm.extend_from_slice(&[1, 5, 1, 0x60, 0, 1, 0x7f]);
    wasm.extend_from_slice(&[3, 3, 2, 0, 0]);
    wasm.extend_from_slice(&[4, 4, 1, 0x70, 0, 1]);
    wasm.extend_from_slice(&[7, 5, 1, 1, b'f', 0, 1]);
    wasm.extend_from_slice(&[9, 7, 1, 0, 0x41, 0, 0x0b, 1, 0]);
    wasm.extend_from_slice(&[10, 15, 2, 4, 0, 0x41, 7, 0x0b]);
    wasm.extend_from_slice(&[8, 0, 0x41, 0, 0x11, 0, 0x80, 0, 0x0b]);
    let module = Arc::new(Module::parse(&wasm).expect("두 바이트 테이블 번호도 0 입니다"));
    let mut inst = Instance::instantiate(&module, 10_000, 1 << 20).unwrap();
    assert_eq!(inst.call_export("f", vec![]).unwrap(), vec![Value::I32(7)]);
}
