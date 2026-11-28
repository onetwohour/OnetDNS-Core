//! Runs the official WebAssembly test scripts against the policy interpreter.
//!
//! The scripts are not vendored. `ONETDNS_WASM_TESTSUITE` names a checkout of
//! WebAssembly/testsuite; CI fetches the pinned commit and runs every top-level `.wast` file, the
//! WebAssembly 3.0 core tests. Without the variable the test reports that it ran nothing.
//! `ONETDNS_WASM_SPEC_FILTER` limits the run to files whose name contains it.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use onetdns_policy::wasmrt::{
    func_type, ErrorKind, Extern, Limits, Module, Ref, Store, ValType, Value,
};
use wast::core::{NanPattern, V128Pattern, WastArgCore, WastRetCore};
use wast::lexer::Lexer;
use wast::parser::{self, ParseBuffer};
use wast::{QuoteWat, Wast, WastArg, WastDirective, WastExecute, WastInvoke, WastRet, Wat};

const SPECTEST: &str = r#"
(module
  (global (export "global_i32") i32 (i32.const 666))
  (global (export "global_i64") i64 (i64.const 666))
  (global (export "global_f32") f32 (f32.const 666.6))
  (global (export "global_f64") f64 (f64.const 666.6))
  (table (export "table") 10 20 funcref)
  (table (export "table64") i64 10 20 funcref)
  (memory (export "memory") 1 2))
"#;

const DIRECTIVE_FUEL: u64 = 1 << 31;

fn limits() -> Limits {
    Limits {
        fuel: DIRECTIVE_FUEL,
        memory_bytes: 1 << 30,
        table_elems: 1 << 24,
        gc_bytes: 1 << 30,
        call_depth: 50_000,
        stack_slots: 4 << 20,
    }
}

struct Runner {
    store: Store,
    spectest: HashMap<String, Extern>,
    registered: HashMap<String, u32>,
    named: HashMap<String, u32>,
    definitions: HashMap<String, Arc<Module>>,
    current: Option<u32>,
    /// Directives run, passed or not.
    run: usize,
}

type Outcome<T> = Result<T, (ErrorKind, String)>;

impl Runner {
    fn new() -> Runner {
        let mut store = Store::new(limits());
        let bytes = wat::parse_str(SPECTEST).expect("spectest 모듈을 만들지 못했습니다");
        let module = Arc::new(Module::parse(&bytes).expect("spectest 모듈이 검증되지 않습니다"));
        let inst = store
            .instantiate(&module, &[])
            .expect("spectest 모듈을 인스턴스로 만들지 못했습니다");
        let mut spectest: HashMap<String, Extern> = module
            .exports()
            .iter()
            .map(|e| (e.name.clone(), store.export(inst, &e.name).expect("export")))
            .collect();
        use ValType::{F32, F64, I32, I64};
        let prints: [(&str, &[ValType]); 7] = [
            ("print", &[]),
            ("print_i32", &[I32]),
            ("print_i64", &[I64]),
            ("print_f32", &[F32]),
            ("print_f64", &[F64]),
            ("print_i32_f32", &[I32, F32]),
            ("print_f64_f64", &[F64, F64]),
        ];
        for (name, params) in prints {
            let f = store.host_func(func_type(params, &[]), Arc::new(|_| Ok(Vec::new())));
            spectest.insert(name.to_string(), Extern::Func(f));
        }
        Runner {
            store,
            spectest,
            registered: HashMap::new(),
            named: HashMap::new(),
            definitions: HashMap::new(),
            current: None,
            run: 0,
        }
    }

    fn resolve(&self, module: &str, name: &str) -> Option<Extern> {
        if module == "spectest" {
            return self.spectest.get(name).copied();
        }
        self.store.export(*self.registered.get(module)?, name)
    }

    fn instantiate(&mut self, module: &Arc<Module>) -> Outcome<u32> {
        let imports = module
            .imports()
            .iter()
            .map(|i| self.resolve(&i.module, &i.name))
            .collect::<Option<Vec<_>>>()
            .ok_or((ErrorKind::Link, "unknown import".to_string()))?;
        self.store
            .instantiate(module, &imports)
            .map_err(|e| (e.kind(), e.to_string()))
    }

    fn compile(bytes: &[u8]) -> Outcome<Arc<Module>> {
        Module::parse(bytes)
            .map(Arc::new)
            .map_err(|e| (e.kind(), e.to_string()))
    }

    fn rejected(bytes: &[u8], kind: ErrorKind) -> Result<(), String> {
        match Self::compile(bytes) {
            Ok(_) => Err("module was accepted".into()),
            Err((k, _)) if k == kind => Ok(()),
            Err((k, e)) => Err(format!("expected {kind:?}, got {k:?}: {e}")),
        }
    }

    fn instance(&self, id: Option<wast::token::Id<'_>>) -> Result<u32, String> {
        match id {
            Some(id) => self
                .named
                .get(id.name())
                .copied()
                .ok_or_else(|| format!("unknown instance {}", id.name())),
            None => self
                .current
                .ok_or_else(|| "no current instance".to_string()),
        }
    }

    fn invoke(&mut self, invoke: &WastInvoke<'_>) -> Result<Outcome<Vec<Value>>, String> {
        let inst = self.instance(invoke.module)?;
        let Some(Extern::Func(f)) = self.store.export(inst, invoke.name) else {
            return Err(format!("no exported function {}", invoke.name));
        };
        let args = invoke.args.iter().map(arg).collect::<Result<Vec<_>, _>>()?;
        Ok(self
            .store
            .invoke(f, &args)
            .map_err(|e| (e.kind(), e.to_string())))
    }

    fn execute(&mut self, exec: &mut WastExecute<'_>) -> Result<Outcome<Vec<Value>>, String> {
        match exec {
            WastExecute::Invoke(invoke) => self.invoke(invoke),
            WastExecute::Wat(wat) => {
                let bytes = encode_wat(wat)?;
                let module = match Self::compile(&bytes) {
                    Ok(m) => m,
                    Err((_, e)) => return Err(format!("module does not compile: {e}")),
                };
                Ok(self.instantiate(&module).map(|_| Vec::new()))
            }
            WastExecute::Get { module, global, .. } => {
                let inst = self.instance(*module)?;
                match self.store.export(inst, global) {
                    Some(Extern::Global(g)) => Ok(Ok(vec![self.store.global_value(g)])),
                    _ => Err(format!("no exported global {global}")),
                }
            }
        }
    }

    fn directive(&mut self, d: WastDirective<'_>) -> Result<(), String> {
        match d {
            WastDirective::Module(mut quote) => {
                let name = quote.name().map(|id| id.name().to_string());
                let bytes = encode(&mut quote)?;
                let module = Self::compile(&bytes)
                    .map_err(|(_, e)| format!("module does not compile: {e}"))?;
                let inst = self
                    .instantiate(&module)
                    .map_err(|(_, e)| format!("module does not instantiate: {e}"))?;
                self.current = Some(inst);
                if let Some(name) = name {
                    self.named.insert(name, inst);
                }
            }
            WastDirective::ModuleDefinition(mut quote) => {
                let name = quote.name().map(|id| id.name().to_string());
                let bytes = encode(&mut quote)?;
                let module = Self::compile(&bytes)
                    .map_err(|(_, e)| format!("module does not compile: {e}"))?;
                if let Some(name) = name {
                    self.definitions.insert(name, module);
                }
            }
            WastDirective::ModuleInstance {
                instance, module, ..
            } => {
                let def = module
                    .and_then(|m| self.definitions.get(m.name()).cloned())
                    .ok_or("unknown module definition")?;
                let inst = self
                    .instantiate(&def)
                    .map_err(|(_, e)| format!("module does not instantiate: {e}"))?;
                self.current = Some(inst);
                if let Some(id) = instance {
                    self.named.insert(id.name().to_string(), inst);
                }
            }
            WastDirective::AssertMalformed { mut module, .. } => match module.encode() {
                Ok(bytes) => Self::rejected(&bytes, ErrorKind::Malformed)?,
                // Malformed text that never becomes a binary.
                Err(_) => {}
            },
            WastDirective::AssertInvalid { mut module, .. } => {
                let bytes = module
                    .encode()
                    .map_err(|e| format!("the text encoder rejects this module: {e}"))?;
                Self::rejected(&bytes, ErrorKind::Invalid)?;
            }
            WastDirective::AssertUnlinkable { mut module, .. } => {
                let bytes = encode_wat(&mut module)?;
                let module = Self::compile(&bytes)
                    .map_err(|(_, e)| format!("module does not compile: {e}"))?;
                match self.instantiate(&module) {
                    Err((ErrorKind::Link, _)) => {}
                    Err((kind, e)) => {
                        return Err(format!("expected a link error, got {kind:?}: {e}"))
                    }
                    Ok(_) => return Err("module linked".into()),
                }
            }
            WastDirective::Register { name, module, .. } => {
                let inst = self.instance(module)?;
                self.registered.insert(name.to_string(), inst);
            }
            WastDirective::Invoke(invoke) => {
                self.invoke(&invoke)?
                    .map_err(|(k, e)| format!("call failed with {k:?}: {e}"))?;
            }
            WastDirective::AssertTrap { mut exec, .. } => match self.execute(&mut exec)? {
                Err((ErrorKind::Trap, _)) => {}
                Err((kind, e)) => return Err(format!("expected a trap, got {kind:?}: {e}")),
                Ok(v) => return Err(format!("expected a trap, got {v:?}")),
            },
            WastDirective::AssertExhaustion { call, .. } => match self.invoke(&call)? {
                Err((ErrorKind::Exhausted, _)) => {}
                Err((kind, e)) => return Err(format!("expected exhaustion, got {kind:?}: {e}")),
                Ok(v) => return Err(format!("expected exhaustion, got {v:?}")),
            },
            WastDirective::AssertException { mut exec, .. } => match self.execute(&mut exec)? {
                Err((ErrorKind::Exception, _)) => {}
                Err((kind, e)) => return Err(format!("expected an exception, got {kind:?}: {e}")),
                Ok(v) => return Err(format!("expected an exception, got {v:?}")),
            },
            WastDirective::AssertReturn {
                mut exec, results, ..
            } => {
                let got = self
                    .execute(&mut exec)?
                    .map_err(|(k, e)| format!("call failed with {k:?}: {e}"))?;
                if got.len() != results.len()
                    || !got.iter().zip(&results).all(|(v, r)| matches_ret(*v, r))
                {
                    return Err(format!("got {got:?}, expected {results:?}"));
                }
            }
            WastDirective::AssertInvalidCustom { .. }
            | WastDirective::AssertMalformedCustom { .. } => {}
            other => return Err(format!("unsupported directive {other:?}")),
        }
        Ok(())
    }
}

fn encode(quote: &mut QuoteWat<'_>) -> Result<Vec<u8>, String> {
    quote
        .encode()
        .map_err(|e| format!("cannot encode module: {e}"))
}

fn encode_wat(wat: &mut Wat<'_>) -> Result<Vec<u8>, String> {
    wat.encode()
        .map_err(|e| format!("cannot encode module: {e}"))
}

fn arg(a: &WastArg<'_>) -> Result<Value, String> {
    let WastArg::Core(a) = a else {
        return Err("component argument".into());
    };
    Ok(match a {
        WastArgCore::I32(v) => Value::I32(*v),
        WastArgCore::I64(v) => Value::I64(*v),
        WastArgCore::F32(v) => Value::F32(v.bits),
        WastArgCore::F64(v) => Value::F64(v.bits),
        WastArgCore::V128(v) => Value::V128(u128::from_le_bytes(v.to_le_bytes())),
        WastArgCore::RefNull(_) => Value::Ref(Ref::Null),
        WastArgCore::RefExtern(n) => Value::Ref(Ref::Extern(*n)),
        WastArgCore::RefHost(n) => Value::Ref(Ref::Host(*n)),
    })
}

fn f32_matches(bits: u32, p: &NanPattern<wast::token::F32>) -> bool {
    match p {
        NanPattern::CanonicalNan => bits & 0x7fff_ffff == 0x7fc0_0000,
        NanPattern::ArithmeticNan => bits & 0x7fc0_0000 == 0x7fc0_0000,
        NanPattern::Value(v) => bits == v.bits,
    }
}

fn f64_matches(bits: u64, p: &NanPattern<wast::token::F64>) -> bool {
    match p {
        NanPattern::CanonicalNan => bits & 0x7fff_ffff_ffff_ffff == 0x7ff8_0000_0000_0000,
        NanPattern::ArithmeticNan => bits & 0x7ff8_0000_0000_0000 == 0x7ff8_0000_0000_0000,
        NanPattern::Value(v) => bits == v.bits,
    }
}

fn v128_matches(v: u128, p: &V128Pattern) -> bool {
    let b = v.to_le_bytes();
    let lane = |i: usize, w: usize| -> u64 {
        let mut x = [0u8; 8];
        x[..w].copy_from_slice(&b[i * w..(i + 1) * w]);
        u64::from_le_bytes(x)
    };
    match p {
        V128Pattern::I8x16(a) => a
            .iter()
            .enumerate()
            .all(|(i, x)| lane(i, 1) == u64::from(*x as u8)),
        V128Pattern::I16x8(a) => a
            .iter()
            .enumerate()
            .all(|(i, x)| lane(i, 2) == u64::from(*x as u16)),
        V128Pattern::I32x4(a) => a
            .iter()
            .enumerate()
            .all(|(i, x)| lane(i, 4) == u64::from(*x as u32)),
        V128Pattern::I64x2(a) => a.iter().enumerate().all(|(i, x)| lane(i, 8) == *x as u64),
        V128Pattern::F32x4(a) => a
            .iter()
            .enumerate()
            .all(|(i, p)| f32_matches(lane(i, 4) as u32, p)),
        V128Pattern::F64x2(a) => a
            .iter()
            .enumerate()
            .all(|(i, p)| f64_matches(lane(i, 8), p)),
    }
}

fn matches_ret(v: Value, r: &WastRet<'_>) -> bool {
    let WastRet::Core(r) = r else {
        return false;
    };
    matches_core(v, r)
}

fn matches_core(v: Value, r: &WastRetCore<'_>) -> bool {
    match (r, v) {
        (WastRetCore::Either(cases), v) => cases.iter().any(|c| matches_core(v, c)),
        (WastRetCore::I32(x), Value::I32(y)) => *x == y,
        (WastRetCore::I64(x), Value::I64(y)) => *x == y,
        (WastRetCore::F32(p), Value::F32(bits)) => f32_matches(bits, p),
        (WastRetCore::F64(p), Value::F64(bits)) => f64_matches(bits, p),
        (WastRetCore::V128(p), Value::V128(x)) => v128_matches(x, p),
        (WastRetCore::RefNull(_), Value::Ref(r)) => r.is_null(),
        (WastRetCore::RefExtern(None), Value::Ref(r)) => matches!(
            r,
            Ref::Extern(_) | Ref::ExternI31(_) | Ref::ExternStruct(_) | Ref::ExternArray(_)
        ),
        (WastRetCore::RefExtern(Some(n)), Value::Ref(r)) => r == Ref::Extern(*n),
        (WastRetCore::RefHost(n), Value::Ref(r)) => r == Ref::Host(*n),
        (WastRetCore::RefFunc(_), Value::Ref(r)) => matches!(r, Ref::Func(_)),
        (WastRetCore::RefAny, Value::Ref(r)) => {
            matches!(
                r,
                Ref::I31(_) | Ref::Struct(_) | Ref::Array(_) | Ref::Host(_)
            )
        }
        (WastRetCore::RefEq, Value::Ref(r)) => {
            matches!(r, Ref::I31(_) | Ref::Struct(_) | Ref::Array(_))
        }
        (WastRetCore::RefArray, Value::Ref(r)) => matches!(r, Ref::Array(_)),
        (WastRetCore::RefStruct, Value::Ref(r)) => matches!(r, Ref::Struct(_)),
        (WastRetCore::RefI31, Value::Ref(r)) => matches!(r, Ref::I31(_)),
        _ => false,
    }
}

/// Parses and runs `text`, a whole script or one top-level form of it starting on line `line0`.
fn run_text(
    runner: &mut Runner,
    text: &str,
    line0: usize,
    path: &Path,
    failures: &mut Vec<String>,
) -> Result<(), wast::Error> {
    let mut lexer = Lexer::new(text);
    // names.wast exports names made of exactly such characters.
    lexer.allow_confusing_unicode(true);
    let buf = ParseBuffer::new_with_lexer(lexer)?;
    let wast: Wast<'_> = parser::parse(&buf)?;
    for d in wast.directives {
        let (line, _) = d.span().linecol_in(text);
        runner.run += 1;
        // A broken interpreter can loop forever; no directive needs this much.
        runner.store.set_fuel(DIRECTIVE_FUEL);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runner.directive(d)))
            .unwrap_or_else(|_| Err("the interpreter panicked".into()));
        if let Err(e) = result {
            failures.push(format!("{}:{}: {e}", path.display(), line0 + line + 1));
        }
    }
    Ok(())
}

/// The top-level forms of a script with the byte offset each starts at.
fn top_level_forms(text: &str) -> Vec<(usize, &str)> {
    let b = text.as_bytes();
    let mut forms = Vec::new();
    let (mut i, mut depth, mut start) = (0, 0usize, 0);
    while i < b.len() {
        match (b[i], b.get(i + 1)) {
            (b';', Some(b';')) => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            (b'(', Some(b';')) => {
                let mut nest = 0;
                while i + 1 < b.len() {
                    if b[i] == b'(' && b[i + 1] == b';' {
                        nest += 1;
                        i += 1;
                    } else if b[i] == b';' && b[i + 1] == b')' {
                        nest -= 1;
                        i += 1;
                        if nest == 0 {
                            break;
                        }
                    }
                    i += 1;
                }
            }
            (b'"', _) => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            (b'(', _) => {
                if depth == 0 {
                    start = i;
                }
                depth += 1;
            }
            (b')', _) => {
                depth -= 1;
                if depth == 0 {
                    forms.push((start, &text[start..=i]));
                }
            }
            _ => {}
        }
        i += 1;
    }
    forms
}

/// Runs one script; returns its failures, each with the line it is on.
///
/// A script the text parser cannot read whole runs form by form. A form it cannot read fails the
/// run, except a module the script expects rejected: text no encoder accepts is rejected before
/// any decoder sees it.
fn run_file(path: &Path) -> (usize, Vec<String>) {
    let text = std::fs::read_to_string(path).expect("테스트 파일을 읽지 못했습니다");
    let mut runner = Runner::new();
    let mut failures = Vec::new();
    if run_text(&mut runner, &text, 0, path, &mut failures).is_ok() {
        return (runner.run, failures);
    }
    let mut runner = Runner::new();
    failures.clear();
    for (start, form) in top_level_forms(&text) {
        let line0 = text[..start].matches('\n').count();
        if let Err(e) = run_text(&mut runner, form, line0, path, &mut failures) {
            let rejected =
                form.starts_with("(assert_invalid") || form.starts_with("(assert_malformed");
            if rejected {
                eprintln!(
                    "note: {}:{}: the text parser rejects this module",
                    path.display(),
                    line0 + 1
                );
            } else {
                failures.push(format!("{}:{}: {e}", path.display(), line0 + 1));
            }
        }
    }
    (runner.run, failures)
}

#[test]
fn official_testsuite() {
    let Some(dir) = std::env::var_os("ONETDNS_WASM_TESTSUITE") else {
        eprintln!("ONETDNS_WASM_TESTSUITE is not set; no spec tests ran");
        return;
    };
    let filter = std::env::var("ONETDNS_WASM_SPEC_FILTER").unwrap_or_default();
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("테스트 모음 디렉터리를 읽지 못했습니다")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "wast"))
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().contains(&filter))
        })
        .collect();
    files.sort();
    assert!(!files.is_empty(), "실행할 .wast 파일이 없습니다");
    let mut failures = Vec::new();
    let mut failed_files = 0;
    let mut run = 0;
    for file in &files {
        let (n, f) = run_file(file);
        run += n;
        if !f.is_empty() {
            failed_files += 1;
            eprintln!("FAIL {} ({} failures)", file.display(), f.len());
            for line in f.iter().take(20) {
                eprintln!("  {line}");
            }
        }
        failures.extend(f);
    }
    eprintln!(
        "{} files, {} failed; {} directives, {} failed",
        files.len(),
        failed_files,
        run,
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "공식 테스트 모음에서 {}개 지시문이 실패했습니다",
        failures.len()
    );
}
