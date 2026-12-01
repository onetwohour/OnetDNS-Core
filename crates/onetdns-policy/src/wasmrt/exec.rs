//! The store, instantiation, and the interpreter.
//!
//! Calls do not recurse on the host stack: callers wait in `frames` while the callee runs in the
//! same loop, so call depth is a counter, tail calls replace a frame, and an exception unwinds by
//! popping frames until a `try_table` region of a frame matches.

use std::collections::HashMap;
use std::sync::Arc;

use super::module::{
    ElemItems, ExportKind, GlobalType, ImportKind, MemType, Mode, Module, TableType, PAGE,
};
use super::op::{Cast, CatchKind, Code, ConstValue, Extend, Op, Target};
use super::types::{self, HeapType, StorageType, TypeInfo, Types, ValType};
use super::value::{Ref, Value};
use super::{num, simd, Error};

pub type HostFunc = Arc<dyn Fn(&[Value]) -> Result<Vec<Value>, Error> + Send + Sync>;

/// A store address of something an instance exports or imports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extern {
    Func(u32),
    Table(u32),
    Memory(u32),
    Global(u32),
    Tag(u32),
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub fuel: u64,
    /// All memories together.
    pub memory_bytes: u64,
    /// All tables together.
    pub table_elems: u64,
    /// Structs, arrays and exceptions together.
    pub gc_bytes: u64,
    pub call_depth: usize,
    pub stack_slots: usize,
}

pub(crate) struct InstData {
    module: Arc<Module>,
    funcs: Box<[u32]>,
    tables: Box<[u32]>,
    mems: Box<[u32]>,
    globals: Box<[u32]>,
    tags: Box<[u32]>,
    elems: Box<[u32]>,
    datas: Box<[u32]>,
    exports: HashMap<String, Extern>,
}

enum FuncKind {
    Wasm { inst: Arc<InstData>, index: u32 },
    Host(HostFunc),
}

struct FuncInst {
    ty: &'static TypeInfo,
    kind: FuncKind,
}

struct TableInst {
    ty: TableType,
    elems: Vec<Ref>,
}

struct MemInst {
    ty: MemType,
    data: Vec<u8>,
}

struct GlobalInst {
    ty: GlobalType,
    value: Value,
}

struct StructObj {
    ty: &'static TypeInfo,
    fields: Box<[Value]>,
}

enum ArrayData {
    /// Elements of a numeric or vector type, little-endian, `size` bytes each.
    Num(Vec<u8>),
    Ref(Vec<Ref>),
}

struct ArrayObj {
    ty: &'static TypeInfo,
    storage: StorageType,
    data: ArrayData,
}

struct ExnObj {
    tag: u32,
    values: Box<[Value]>,
}

struct Frame {
    inst: Arc<InstData>,
    func: u32,
    pc: u32,
    /// Stack index of the first parameter.
    base: u32,
    results: u32,
}

pub struct Store {
    funcs: Vec<FuncInst>,
    tables: Vec<TableInst>,
    mems: Vec<MemInst>,
    globals: Vec<GlobalInst>,
    tags: Vec<&'static TypeInfo>,
    elems: Vec<Vec<Ref>>,
    datas: Vec<Arc<[u8]>>,
    structs: Vec<StructObj>,
    arrays: Vec<ArrayObj>,
    exns: Vec<ExnObj>,
    instances: Vec<Arc<InstData>>,
    limits: Limits,
    fuel: u64,
    mem_bytes: u64,
    table_elems: u64,
    gc_bytes: u64,
    stack: Vec<Value>,
    frames: Vec<Frame>,
    /// Memory buffers of a previous use, kept for their capacity.
    spare: Vec<Vec<u8>>,
}

fn oob_memory() -> Error {
    Error::trap("out of bounds memory access")
}

fn oob_table() -> Error {
    Error::trap("out of bounds table access")
}

fn oob_array() -> Error {
    Error::trap("out of bounds array access")
}

/// `start..start + len` within `size`, or None.
fn span(start: u64, len: u64, size: usize) -> Option<std::ops::Range<usize>> {
    let end = start.checked_add(len)?;
    (end <= size as u64).then(|| start as usize..end as usize)
}

fn address(is64: bool, v: u64) -> Value {
    if is64 {
        Value::I64(v as i64)
    } else {
        Value::I32(v as u32 as i32)
    }
}

fn pack(storage: StorageType, v: Value) -> Value {
    match storage {
        StorageType::I8 => Value::I32(v.i32() & 0xff),
        StorageType::I16 => Value::I32(v.i32() & 0xffff),
        StorageType::Val(_) => v,
    }
}

fn unpack(storage: StorageType, v: Value, ext: Extend) -> Value {
    let bits = match storage {
        StorageType::I8 => 8,
        StorageType::I16 => 16,
        StorageType::Val(_) => return v,
    };
    let x = v.i32();
    Value::I32(match ext {
        Extend::Signed => (x << (32 - bits)) >> (32 - bits),
        _ => x,
    })
}

fn default_field(storage: StorageType) -> Value {
    Value::default_for(storage.unpacked())
}

fn write_num(storage: StorageType, v: Value, out: &mut [u8]) {
    match (storage, v) {
        (StorageType::I8, Value::I32(x)) => out[0] = x as u8,
        (StorageType::I16, Value::I32(x)) => out.copy_from_slice(&(x as u16).to_le_bytes()),
        (_, Value::I32(x)) => out.copy_from_slice(&x.to_le_bytes()),
        (_, Value::I64(x)) => out.copy_from_slice(&x.to_le_bytes()),
        (_, Value::F32(x)) => out.copy_from_slice(&x.to_le_bytes()),
        (_, Value::F64(x)) => out.copy_from_slice(&x.to_le_bytes()),
        (_, Value::V128(x)) => out.copy_from_slice(&x.to_le_bytes()),
        (_, Value::Ref(_)) => unreachable!("references live in reference arrays"),
    }
}

fn read_num(storage: StorageType, b: &[u8]) -> Value {
    match storage {
        StorageType::I8 => Value::I32(i32::from(b[0])),
        StorageType::I16 => Value::I32(i32::from(u16::from_le_bytes([b[0], b[1]]))),
        StorageType::Val(ValType::I32) => Value::I32(i32::from_le_bytes(b.try_into().expect("4"))),
        StorageType::Val(ValType::F32) => Value::F32(u32::from_le_bytes(b.try_into().expect("4"))),
        StorageType::Val(ValType::I64) => Value::I64(i64::from_le_bytes(b.try_into().expect("8"))),
        StorageType::Val(ValType::F64) => Value::F64(u64::from_le_bytes(b.try_into().expect("8"))),
        StorageType::Val(ValType::V128) => {
            Value::V128(u128::from_le_bytes(b.try_into().expect("16")))
        }
        StorageType::Val(ValType::Ref(_)) => unreachable!("references live in reference arrays"),
    }
}

impl ArrayObj {
    fn len(&self) -> usize {
        match &self.data {
            ArrayData::Num(b) => b.len() / self.storage.size(),
            ArrayData::Ref(r) => r.len(),
        }
    }

    fn get(&self, i: usize) -> Value {
        match &self.data {
            ArrayData::Num(b) => {
                let size = self.storage.size();
                read_num(self.storage, &b[i * size..(i + 1) * size])
            }
            ArrayData::Ref(r) => Value::Ref(r[i]),
        }
    }

    fn set(&mut self, i: usize, v: Value) {
        let size = self.storage.size();
        match &mut self.data {
            ArrayData::Num(b) => write_num(self.storage, v, &mut b[i * size..(i + 1) * size]),
            ArrayData::Ref(r) => r[i] = v.reference(),
        }
    }
}

enum Flow {
    /// The same frame goes on.
    Next,
    /// Another frame runs now.
    Switch,
    /// The frame the host called returned.
    Done,
}

impl Store {
    pub fn new(limits: Limits) -> Store {
        Store {
            funcs: Vec::new(),
            tables: Vec::new(),
            mems: Vec::new(),
            globals: Vec::new(),
            tags: Vec::new(),
            elems: Vec::new(),
            datas: Vec::new(),
            structs: Vec::new(),
            arrays: Vec::new(),
            exns: Vec::new(),
            instances: Vec::new(),
            fuel: limits.fuel,
            limits,
            mem_bytes: 0,
            table_elems: 0,
            gc_bytes: 0,
            stack: Vec::new(),
            frames: Vec::new(),
            spare: Vec::new(),
        }
    }

    /// Empties the store for another use, keeping memory buffers for their capacity.
    pub fn reset(&mut self, limits: Limits) {
        self.spare.extend(self.mems.drain(..).map(|m| m.data));
        self.funcs.clear();
        self.tables.clear();
        self.globals.clear();
        self.tags.clear();
        self.elems.clear();
        self.datas.clear();
        self.structs.clear();
        self.arrays.clear();
        self.exns.clear();
        self.instances.clear();
        self.stack.clear();
        self.frames.clear();
        self.limits = limits;
        self.fuel = limits.fuel;
        self.mem_bytes = 0;
        self.table_elems = 0;
        self.gc_bytes = 0;
    }

    pub fn memory_capacity(&self) -> usize {
        let live: usize = self.mems.iter().map(|m| m.data.capacity()).sum();
        live + self.spare.iter().map(Vec::capacity).sum::<usize>()
    }

    pub fn fuel_remaining(&self) -> u64 {
        self.fuel
    }

    pub fn set_fuel(&mut self, fuel: u64) {
        self.fuel = fuel;
    }

    pub fn export(&self, instance: u32, name: &str) -> Option<Extern> {
        self.instances[instance as usize].exports.get(name).copied()
    }

    pub fn instance_memory(&self, instance: u32, index: u32) -> Option<u32> {
        self.instances[instance as usize]
            .mems
            .get(index as usize)
            .copied()
    }

    pub fn memory(&self, m: u32) -> &[u8] {
        &self.mems[m as usize].data
    }

    pub fn memory_mut(&mut self, m: u32) -> &mut [u8] {
        &mut self.mems[m as usize].data
    }

    pub fn global_value(&self, g: u32) -> Value {
        self.globals[g as usize].value
    }

    pub fn host_func(&mut self, ty: &'static TypeInfo, f: HostFunc) -> u32 {
        self.funcs.push(FuncInst {
            ty,
            kind: FuncKind::Host(f),
        });
        (self.funcs.len() - 1) as u32
    }

    fn charge_gc(&mut self, bytes: u64) -> Result<(), Error> {
        self.gc_bytes = self.gc_bytes.saturating_add(bytes);
        if self.gc_bytes > self.limits.gc_bytes {
            return Err(Error::limit("WASM GC heap limit exceeded"));
        }
        Ok(())
    }

    fn charge_fuel(&mut self, units: u64) -> Result<(), Error> {
        if units > self.fuel {
            self.fuel = 0;
            return Err(Error::out_of_fuel());
        }
        self.fuel -= units;
        Ok(())
    }

    fn new_memory(&mut self, ty: MemType) -> Result<u32, Error> {
        let bytes = ty
            .min
            .checked_mul(PAGE)
            .filter(|b| self.mem_bytes.saturating_add(*b) <= self.limits.memory_bytes)
            .ok_or_else(|| Error::limit("WASM memory limit exceeded"))?;
        self.mem_bytes += bytes;
        let mut data = self.spare.pop().unwrap_or_default();
        data.clear();
        data.resize(bytes as usize, 0);
        self.mems.push(MemInst { ty, data });
        Ok((self.mems.len() - 1) as u32)
    }

    fn new_table(&mut self, ty: TableType, init: Ref) -> Result<u32, Error> {
        if self.table_elems.saturating_add(ty.min) > self.limits.table_elems {
            return Err(Error::limit("WASM table limit exceeded"));
        }
        self.table_elems += ty.min;
        self.tables.push(TableInst {
            ty,
            elems: vec![init; ty.min as usize],
        });
        Ok((self.tables.len() - 1) as u32)
    }

    fn check_import(&self, module: &Module, kind: &ImportKind, ext: Extern) -> Result<(), Error> {
        let limits_match = |size: u64, max: Option<u64>, want_min: u64, want_max: Option<u64>| {
            size >= want_min
                && match want_max {
                    None => true,
                    Some(w) => max.is_some_and(|m| m <= w),
                }
        };
        let ok = match (kind, ext) {
            (ImportKind::Func(t), Extern::Func(a)) => {
                self.funcs[a as usize].ty.is_sub_of(module.types.info(*t)?)
            }
            (ImportKind::Table(want), Extern::Table(a)) => {
                let t = &self.tables[a as usize];
                t.ty.elem == want.elem
                    && t.ty.is64 == want.is64
                    && limits_match(t.elems.len() as u64, t.ty.max, want.min, want.max)
            }
            (ImportKind::Memory(want), Extern::Memory(a)) => {
                let m = &self.mems[a as usize];
                m.ty.is64 == want.is64
                    && limits_match(m.data.len() as u64 / PAGE, m.ty.max, want.min, want.max)
            }
            (ImportKind::Global(want), Extern::Global(a)) => {
                let g = self.globals[a as usize].ty;
                g.mutable == want.mutable
                    && if g.mutable {
                        g.ty == want.ty
                    } else {
                        types::val_sub(&types::Registered, g.ty, want.ty)
                    }
            }
            (ImportKind::Tag(t), Extern::Tag(a)) => {
                self.tags[a as usize].id == module.types.info(*t)?.id
            }
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(Error::link("incompatible import type"))
        }
    }

    /// Instantiates a module with imports in the module's import order. A trap in a segment or
    /// the start function leaves the writes before it in place, as the specification requires.
    pub fn instantiate(&mut self, module: &Arc<Module>, imports: &[Extern]) -> Result<u32, Error> {
        if imports.len() != module.imports.len() {
            return Err(Error::link("unknown import"));
        }
        let mut funcs = Vec::with_capacity(module.funcs.len());
        let mut tables = Vec::with_capacity(module.tables.len());
        let mut mems = Vec::with_capacity(module.mems.len());
        let mut globals = Vec::with_capacity(module.globals.len());
        let mut tags = Vec::with_capacity(module.tags.len());
        for (import, ext) in module.imports.iter().zip(imports) {
            self.check_import(module, &import.kind, *ext)?;
            match *ext {
                Extern::Func(a) => funcs.push(a),
                Extern::Table(a) => tables.push(a),
                Extern::Memory(a) => mems.push(a),
                Extern::Global(a) => globals.push(a),
                Extern::Tag(a) => tags.push(a),
            }
        }
        let next = |n: usize, count: usize| (n as u32..(n + count) as u32);
        funcs.extend(next(self.funcs.len(), module.code.len()));
        tables.extend(next(self.tables.len(), module.table_inits.len()));
        mems.extend(next(self.mems.len(), module.mems.len() - mems.len()));
        globals.extend(next(self.globals.len(), module.global_inits.len()));
        tags.extend(next(self.tags.len(), module.tags.len() - tags.len()));
        let elems: Box<[u32]> = next(self.elems.len(), module.elems.len()).collect();
        let datas: Box<[u32]> = next(self.datas.len(), module.datas.len()).collect();
        let exports = module
            .exports
            .iter()
            .map(|e| {
                let i = e.index as usize;
                let ext = match e.kind {
                    ExportKind::Func => Extern::Func(funcs[i]),
                    ExportKind::Table => Extern::Table(tables[i]),
                    ExportKind::Memory => Extern::Memory(mems[i]),
                    ExportKind::Global => Extern::Global(globals[i]),
                    ExportKind::Tag => Extern::Tag(tags[i]),
                };
                (e.name.clone(), ext)
            })
            .collect();
        let inst = Arc::new(InstData {
            module: module.clone(),
            funcs: funcs.into(),
            tables: tables.into(),
            mems: mems.into(),
            globals: globals.into(),
            tags: tags.into(),
            elems,
            datas,
            exports,
        });
        let imported = module.imported;
        for i in 0..module.code.len() {
            let ty = module
                .types
                .info(module.funcs[imported.funcs as usize + i])?;
            self.funcs.push(FuncInst {
                ty,
                kind: FuncKind::Wasm {
                    inst: inst.clone(),
                    index: i as u32,
                },
            });
        }
        for (i, init) in module.global_inits.iter().enumerate() {
            let value = self.eval_const(&inst, init)?;
            let ty = module.globals[imported.globals as usize + i];
            self.globals.push(GlobalInst { ty, value });
        }
        for (i, init) in module.table_inits.iter().enumerate() {
            let value = match init {
                Some(code) => self.eval_const(&inst, code)?.reference(),
                None => Ref::Null,
            };
            self.new_table(module.tables[imported.tables as usize + i], value)?;
        }
        for ty in &module.mems[imported.mems as usize..] {
            self.new_memory(*ty)?;
        }
        for t in &module.tags[imported.tags as usize..] {
            self.tags.push(module.types.info(*t)?);
        }
        for elem in &module.elems {
            let refs = match &elem.items {
                ElemItems::Funcs(fs) => fs
                    .iter()
                    .map(|f| Ref::Func(inst.funcs[*f as usize]))
                    .collect(),
                ElemItems::Exprs(es) => es
                    .iter()
                    .map(|e| Ok(self.eval_const(&inst, e)?.reference()))
                    .collect::<Result<_, Error>>()?,
            };
            self.elems.push(refs);
        }
        for data in &module.datas {
            self.datas.push(data.bytes.clone());
        }
        self.instances.push(inst.clone());
        let id = (self.instances.len() - 1) as u32;

        for (i, elem) in module.elems.iter().enumerate() {
            match &elem.mode {
                Mode::Active { index, offset } => {
                    let d = self.eval_const(&inst, offset)?.address();
                    let n = self.elems[inst.elems[i] as usize].len() as u64;
                    self.table_init(inst.tables[*index as usize], inst.elems[i], d, 0, n)?;
                    self.elems[inst.elems[i] as usize] = Vec::new();
                }
                Mode::Declarative => self.elems[inst.elems[i] as usize] = Vec::new(),
                Mode::Passive => {}
            }
        }
        for (i, data) in module.datas.iter().enumerate() {
            if let Mode::Active { index, offset } = &data.mode {
                let d = self.eval_const(&inst, offset)?.address();
                let n = data.bytes.len() as u64;
                self.memory_init(inst.mems[*index as usize], inst.datas[i], d, 0, n)?;
                self.datas[inst.datas[i] as usize] = Arc::from([]);
            }
        }
        if let Some(start) = module.start {
            self.invoke(inst.funcs[start as usize], &[])?;
        }
        Ok(id)
    }

    /// Evaluates a constant expression on top of the stack.
    fn eval_const(&mut self, inst: &Arc<InstData>, code: &Code) -> Result<Value, Error> {
        let sp = self.stack.len();
        for op in code.ops.iter() {
            match op {
                Op::Const(c) => self.stack.push(const_value(*c)),
                Op::GlobalGet(g) => {
                    let v = self.globals[inst.globals[*g as usize] as usize].value;
                    self.stack.push(v);
                }
                Op::RefNull => self.stack.push(Value::Ref(Ref::Null)),
                Op::RefFunc(f) => self
                    .stack
                    .push(Value::Ref(Ref::Func(inst.funcs[*f as usize]))),
                Op::Num(n) => num::exec(*n, &mut self.stack)?,
                Op::Return => break,
                other => self.gc_op(inst, other)?,
            }
        }
        let v = self.stack.pop().expect("validated constant");
        debug_assert_eq!(self.stack.len(), sp);
        Ok(v)
    }

    /// Calls a function from the host with the arguments given.
    pub fn invoke(&mut self, func: u32, args: &[Value]) -> Result<Vec<Value>, Error> {
        let ty = self.funcs[func as usize].ty.func().expect("function type");
        if args.len() != ty.params.len() {
            return Err(Error::trap("wrong number of arguments"));
        }
        let sp = self.stack.len();
        let depth = self.frames.len();
        self.stack.extend_from_slice(args);
        match self.enter(func, depth) {
            Ok(()) => Ok(self.stack.split_off(sp)),
            Err(e) => {
                self.stack.truncate(sp);
                self.frames.truncate(depth);
                Err(e)
            }
        }
    }

    fn enter(&mut self, func: u32, depth: usize) -> Result<(), Error> {
        let f = &self.funcs[func as usize];
        let ty = f.ty.func().expect("function type");
        match &f.kind {
            FuncKind::Host(h) => {
                let h = h.clone();
                self.call_host(&h, ty.params.len())
            }
            FuncKind::Wasm { inst, index } => {
                let (inst, index) = (inst.clone(), *index);
                if self.frames.len() >= self.limits.call_depth {
                    return Err(Error::exhausted());
                }
                let frame = self.frame(inst, index, ty)?;
                self.run(frame, depth)
            }
        }
    }

    fn call_host(&mut self, h: &HostFunc, params: usize) -> Result<(), Error> {
        let at = self.stack.len() - params;
        let results = h(&self.stack[at..])?;
        self.stack.truncate(at);
        self.stack.extend_from_slice(&results);
        Ok(())
    }

    /// A frame for a call whose arguments are on top of the stack.
    fn frame(
        &mut self,
        inst: Arc<InstData>,
        func: u32,
        ty: &types::FuncType,
    ) -> Result<Frame, Error> {
        let base = self.stack.len() - ty.params.len();
        {
            let code = &inst.module.code[func as usize];
            let need = self.stack.len() + code.locals.len() + code.max_height as usize;
            if need > self.limits.stack_slots {
                return Err(Error::exhausted());
            }
            self.stack
                .extend(code.locals.iter().map(|t| Value::default_for(*t)));
        }
        Ok(Frame {
            inst,
            func,
            pc: 0,
            base: base as u32,
            results: ty.results.len() as u32,
        })
    }

    /// Calls `func`, whose arguments are on top of the stack, from the frame `f`.
    fn call(&mut self, func: u32, f: &mut Frame) -> Result<Flow, Error> {
        let callee = &self.funcs[func as usize];
        let ty = callee.ty.func().expect("function type");
        match &callee.kind {
            FuncKind::Host(h) => {
                let h = h.clone();
                self.call_host(&h, ty.params.len())?;
                Ok(Flow::Next)
            }
            FuncKind::Wasm { inst, index } => {
                let (inst, index) = (inst.clone(), *index);
                if self.frames.len() + 1 >= self.limits.call_depth {
                    return Err(Error::exhausted());
                }
                let frame = self.frame(inst, index, ty)?;
                let caller = std::mem::replace(f, frame);
                self.frames.push(caller);
                Ok(Flow::Switch)
            }
        }
    }

    fn tail_call(&mut self, func: u32, f: &mut Frame, entry: usize) -> Result<Flow, Error> {
        let callee = &self.funcs[func as usize];
        let ty = callee.ty.func().expect("function type");
        let n = ty.params.len();
        let len = self.stack.len();
        let base = f.base as usize;
        let kind = match &callee.kind {
            FuncKind::Host(h) => Err(h.clone()),
            FuncKind::Wasm { inst, index } => Ok((inst.clone(), *index)),
        };
        self.stack.copy_within(len - n..len, base);
        self.stack.truncate(base + n);
        match kind {
            Ok((inst, index)) => {
                *f = self.frame(inst, index, ty)?;
                Ok(Flow::Switch)
            }
            Err(h) => {
                self.call_host(&h, n)?;
                Ok(self.ret(f, entry))
            }
        }
    }

    fn ret(&mut self, f: &mut Frame, entry: usize) -> Flow {
        let n = f.results as usize;
        let len = self.stack.len();
        let base = f.base as usize;
        self.stack.copy_within(len - n..len, base);
        self.stack.truncate(base + n);
        if self.frames.len() > entry {
            *f = self.frames.pop().expect("a caller");
            Flow::Switch
        } else {
            Flow::Done
        }
    }

    /// Unwinds from the op before `f.pc` to the innermost matching handler.
    fn throw(&mut self, exn: u32, f: &mut Frame, entry: usize) -> Result<(), Error> {
        loop {
            let at = f.pc - 1;
            let inst = f.inst.clone();
            let code = &inst.module.code[f.func as usize];
            for region in code.regions.iter().rev() {
                if region.start > at || at >= region.end {
                    continue;
                }
                for c in region.catches.iter() {
                    let tag = self.exns[exn as usize].tag;
                    let (hit, values, with_ref) = match c.kind {
                        CatchKind::Tag(t) => (inst.tags[t as usize] == tag, true, false),
                        CatchKind::TagRef(t) => (inst.tags[t as usize] == tag, true, true),
                        CatchKind::All => (true, false, false),
                        CatchKind::AllRef => (true, false, true),
                    };
                    if !hit {
                        continue;
                    }
                    self.stack
                        .truncate(f.base as usize + c.target.height as usize);
                    if values {
                        let vals = &self.exns[exn as usize].values;
                        self.stack.extend_from_slice(vals);
                    }
                    if with_ref {
                        self.stack.push(Value::Ref(Ref::Exn(exn)));
                    }
                    f.pc = c.target.pc;
                    return Ok(());
                }
            }
            self.stack.truncate(f.base as usize);
            if self.frames.len() <= entry {
                return Err(Error::exception());
            }
            *f = self.frames.pop().expect("a caller");
        }
    }

    fn branch(&mut self, base: usize, t: &Target) -> usize {
        let keep = t.keep as usize;
        let dst = base + t.height as usize;
        let len = self.stack.len();
        if dst + keep != len {
            self.stack.copy_within(len - keep..len, dst);
            self.stack.truncate(dst + keep);
        }
        t.pc as usize
    }

    fn ref_test(&self, r: Ref, cast: &Cast, inst: &InstData) -> bool {
        use HeapType as H;
        if r.is_null() {
            return cast.nullable;
        }
        match cast.heap {
            H::Any => matches!(
                r,
                Ref::I31(_) | Ref::Struct(_) | Ref::Array(_) | Ref::Host(_)
            ),
            H::Eq => matches!(r, Ref::I31(_) | Ref::Struct(_) | Ref::Array(_)),
            H::I31 => matches!(r, Ref::I31(_)),
            H::Struct => matches!(r, Ref::Struct(_)),
            H::Array => matches!(r, Ref::Array(_)),
            H::Func => matches!(r, Ref::Func(_)),
            H::Exn => matches!(r, Ref::Exn(_)),
            H::Extern => matches!(
                r,
                Ref::Extern(_) | Ref::ExternI31(_) | Ref::ExternStruct(_) | Ref::ExternArray(_)
            ),
            H::None | H::NoFunc | H::NoExtern | H::NoExn | H::Rec(_) => false,
            H::Def(id) => {
                let target = inst.module.types.get(id);
                match r {
                    Ref::Struct(s) => self.structs[s as usize].ty.is_sub_of(target),
                    Ref::Array(a) => self.arrays[a as usize].ty.is_sub_of(target),
                    Ref::Func(f) => self.funcs[f as usize].ty.is_sub_of(target),
                    _ => false,
                }
            }
        }
    }

    fn table_init(&mut self, table: u32, elem: u32, d: u64, s: u64, n: u64) -> Result<(), Error> {
        let src = span(s, n, self.elems[elem as usize].len()).ok_or_else(oob_table)?;
        let dst = span(d, n, self.tables[table as usize].elems.len()).ok_or_else(oob_table)?;
        self.charge_fuel(n / 64)?;
        let (elems, tables) = (&self.elems, &mut self.tables);
        tables[table as usize].elems[dst].copy_from_slice(&elems[elem as usize][src]);
        Ok(())
    }

    fn memory_init(&mut self, mem: u32, data: u32, d: u64, s: u64, n: u64) -> Result<(), Error> {
        let src = span(s, n, self.datas[data as usize].len()).ok_or_else(oob_memory)?;
        let dst = span(d, n, self.mems[mem as usize].data.len()).ok_or_else(oob_memory)?;
        self.charge_fuel(n / 64)?;
        let bytes = self.datas[data as usize].clone();
        self.mems[mem as usize].data[dst].copy_from_slice(&bytes[src]);
        Ok(())
    }

    fn alloc_array(&mut self, info: &'static TypeInfo, data: ArrayData) -> Result<(), Error> {
        let storage = info.element().expect("array type").storage;
        let idx = u32::try_from(self.arrays.len()).map_err(|_| Error::limit("too many arrays"))?;
        self.arrays.push(ArrayObj {
            ty: info,
            storage,
            data,
        });
        self.stack.push(Value::Ref(Ref::Array(idx)));
        Ok(())
    }

    /// Charges the heap for `n` elements of `storage` before they are allocated.
    fn reserve_array(&mut self, storage: StorageType, n: u64) -> Result<(), Error> {
        let elem = match storage.unpacked() {
            ValType::Ref(_) => std::mem::size_of::<Ref>() as u64,
            _ => storage.size() as u64,
        };
        let bytes = n
            .checked_mul(elem)
            .ok_or_else(|| Error::limit("WASM GC heap limit exceeded"))?;
        self.charge_gc(bytes.saturating_add(32))?;
        self.charge_fuel(bytes / 64)
    }

    fn array_filled(&mut self, info: &'static TypeInfo, v: Value, n: u64) -> Result<(), Error> {
        let storage = info.element().expect("array type").storage;
        self.reserve_array(storage, n)?;
        let data = match v {
            Value::Ref(r) => ArrayData::Ref(vec![r; n as usize]),
            v => {
                let size = storage.size();
                let mut one = [0u8; 16];
                write_num(storage, v, &mut one[..size]);
                ArrayData::Num(one[..size].repeat(n as usize))
            }
        };
        self.alloc_array(info, data)
    }

    fn pop(&mut self) -> Value {
        self.stack.pop().expect("validated operand")
    }

    fn pop_u64(&mut self) -> u64 {
        self.pop().address()
    }

    fn pop_ref(&mut self) -> Ref {
        self.pop().reference()
    }

    fn struct_ref(&mut self) -> Result<usize, Error> {
        match self.pop_ref() {
            Ref::Struct(s) => Ok(s as usize),
            Ref::Null => Err(Error::trap("null structure reference")),
            other => unreachable!("validated struct operand {other:?}"),
        }
    }

    fn array_ref(&mut self) -> Result<usize, Error> {
        match self.pop_ref() {
            Ref::Array(a) => Ok(a as usize),
            Ref::Null => Err(Error::trap("null array reference")),
            other => unreachable!("validated array operand {other:?}"),
        }
    }

    /// The instructions that allocate or read GC objects, shared by bodies and constant
    /// expressions.
    fn gc_op(&mut self, inst: &InstData, op: &Op) -> Result<(), Error> {
        let types = &inst.module.types;
        match op {
            Op::StructNew(ty) | Op::StructNewDefault(ty) => {
                let info = types.info(*ty)?;
                let fields = info.fields().expect("struct type");
                self.charge_gc(16 + 16 * fields.len() as u64)?;
                let values: Box<[Value]> = if matches!(op, Op::StructNew(_)) {
                    let at = self.stack.len() - fields.len();
                    let vals = self
                        .stack
                        .drain(at..)
                        .zip(fields.iter())
                        .map(|(v, f)| pack(f.storage, v))
                        .collect();
                    vals
                } else {
                    fields.iter().map(|f| default_field(f.storage)).collect()
                };
                let idx = u32::try_from(self.structs.len())
                    .map_err(|_| Error::limit("too many structs"))?;
                self.structs.push(StructObj {
                    ty: info,
                    fields: values,
                });
                self.stack.push(Value::Ref(Ref::Struct(idx)));
            }
            Op::StructGet { ty, field, ext } => {
                let s = self.struct_ref()?;
                let storage =
                    types.info(*ty)?.fields().expect("struct type")[*field as usize].storage;
                let v = self.structs[s].fields[*field as usize];
                self.stack.push(unpack(storage, v, *ext));
            }
            Op::StructSet { ty, field } => {
                let v = self.pop();
                let s = self.struct_ref()?;
                let storage =
                    types.info(*ty)?.fields().expect("struct type")[*field as usize].storage;
                self.structs[s].fields[*field as usize] = pack(storage, v);
            }
            Op::ArrayNew(ty) => {
                let n = u64::from(self.pop().i32() as u32);
                let v = self.pop();
                self.array_filled(types.info(*ty)?, v, n)?;
            }
            Op::ArrayNewDefault(ty) => {
                let n = u64::from(self.pop().i32() as u32);
                let info = types.info(*ty)?;
                let v = default_field(info.element().expect("array type").storage);
                self.array_filled(info, v, n)?;
            }
            Op::ArrayNewFixed { ty, len } => {
                let info = types.info(*ty)?;
                let storage = info.element().expect("array type").storage;
                self.reserve_array(storage, u64::from(*len))?;
                let at = self.stack.len() - *len as usize;
                let data = match storage.unpacked() {
                    ValType::Ref(_) => {
                        ArrayData::Ref(self.stack.drain(at..).map(Value::reference).collect())
                    }
                    _ => {
                        let size = storage.size();
                        let mut bytes = vec![0u8; size * *len as usize];
                        for (chunk, v) in bytes.chunks_mut(size).zip(self.stack.drain(at..)) {
                            write_num(storage, pack(storage, v), chunk);
                        }
                        ArrayData::Num(bytes)
                    }
                };
                self.alloc_array(info, data)?;
            }
            Op::ArrayNewData { ty, data } => {
                let n = u64::from(self.pop().i32() as u32);
                let s = u64::from(self.pop().i32() as u32);
                let info = types.info(*ty)?;
                let storage = info.element().expect("array type").storage;
                let bytes = self.datas[inst.datas[*data as usize] as usize].clone();
                let len = n
                    .checked_mul(storage.size() as u64)
                    .ok_or_else(oob_memory)?;
                let src = span(s, len, bytes.len()).ok_or_else(oob_memory)?;
                self.reserve_array(storage, n)?;
                self.alloc_array(info, ArrayData::Num(bytes[src].to_vec()))?;
            }
            Op::ArrayNewElem { ty, elem } => {
                let n = u64::from(self.pop().i32() as u32);
                let s = u64::from(self.pop().i32() as u32);
                let info = types.info(*ty)?;
                let e = inst.elems[*elem as usize] as usize;
                let src = span(s, n, self.elems[e].len()).ok_or_else(oob_table)?;
                self.reserve_array(info.element().expect("array type").storage, n)?;
                let refs = self.elems[e][src].to_vec();
                self.alloc_array(info, ArrayData::Ref(refs))?;
            }
            Op::ArrayGet(ext) => {
                let i = self.pop().i32() as u32 as usize;
                let a = self.array_ref()?;
                let arr = &self.arrays[a];
                if i >= arr.len() {
                    return Err(oob_array());
                }
                let v = unpack(arr.storage, arr.get(i), *ext);
                self.stack.push(v);
            }
            Op::ArraySet => {
                let v = self.pop();
                let i = self.pop().i32() as u32 as usize;
                let a = self.array_ref()?;
                let arr = &mut self.arrays[a];
                if i >= arr.len() {
                    return Err(oob_array());
                }
                let v = pack(arr.storage, v);
                arr.set(i, v);
            }
            Op::ArrayLen => {
                let a = self.array_ref()?;
                let n = self.arrays[a].len();
                self.stack.push(Value::I32(n as i32));
            }
            Op::ArrayFill => {
                let n = u64::from(self.pop().i32() as u32);
                let v = self.pop();
                let d = u64::from(self.pop().i32() as u32);
                let a = self.array_ref()?;
                let range = span(d, n, self.arrays[a].len()).ok_or_else(oob_array)?;
                self.charge_fuel(n / 64)?;
                let arr = &mut self.arrays[a];
                let v = pack(arr.storage, v);
                for i in range {
                    arr.set(i, v);
                }
            }
            Op::ArrayCopy => {
                let n = u64::from(self.pop().i32() as u32);
                let s = u64::from(self.pop().i32() as u32);
                let src = self.array_ref()?;
                let d = u64::from(self.pop().i32() as u32);
                let dst = self.array_ref()?;
                let sr = span(s, n, self.arrays[src].len()).ok_or_else(oob_array)?;
                let dr = span(d, n, self.arrays[dst].len()).ok_or_else(oob_array)?;
                self.charge_fuel(n / 64)?;
                match &self.arrays[src].data {
                    ArrayData::Num(b) => {
                        let size = self.arrays[src].storage.size();
                        let part = b[sr.start * size..sr.end * size].to_vec();
                        if let ArrayData::Num(out) = &mut self.arrays[dst].data {
                            out[dr.start * size..dr.end * size].copy_from_slice(&part);
                        }
                    }
                    ArrayData::Ref(r) => {
                        let part = r[sr].to_vec();
                        if let ArrayData::Ref(out) = &mut self.arrays[dst].data {
                            out[dr].copy_from_slice(&part);
                        }
                    }
                }
            }
            Op::ArrayInitData(data) => {
                let n = u64::from(self.pop().i32() as u32);
                let s = u64::from(self.pop().i32() as u32);
                let d = u64::from(self.pop().i32() as u32);
                let a = self.array_ref()?;
                let dr = span(d, n, self.arrays[a].len()).ok_or_else(oob_array)?;
                let size = self.arrays[a].storage.size();
                let bytes = self.datas[inst.datas[*data as usize] as usize].clone();
                let len = n.checked_mul(size as u64).ok_or_else(oob_memory)?;
                let sr = span(s, len, bytes.len()).ok_or_else(oob_memory)?;
                self.charge_fuel(len / 64)?;
                if let ArrayData::Num(out) = &mut self.arrays[a].data {
                    out[dr.start * size..dr.end * size].copy_from_slice(&bytes[sr]);
                }
            }
            Op::ArrayInitElem(elem) => {
                let n = u64::from(self.pop().i32() as u32);
                let s = u64::from(self.pop().i32() as u32);
                let d = u64::from(self.pop().i32() as u32);
                let a = self.array_ref()?;
                let dr = span(d, n, self.arrays[a].len()).ok_or_else(oob_array)?;
                let e = inst.elems[*elem as usize] as usize;
                let sr = span(s, n, self.elems[e].len()).ok_or_else(oob_table)?;
                self.charge_fuel(n / 64)?;
                let (elems, arrays) = (&self.elems, &mut self.arrays);
                if let ArrayData::Ref(out) = &mut arrays[a].data {
                    out[dr].copy_from_slice(&elems[e][sr]);
                }
            }
            Op::RefI31 => {
                let v = self.pop().i32();
                self.stack
                    .push(Value::Ref(Ref::I31(v as u32 & 0x7fff_ffff)));
            }
            Op::I31Get(ext) => {
                let v = match self.pop_ref() {
                    Ref::I31(v) => v,
                    Ref::Null => return Err(Error::trap("null i31 reference")),
                    other => unreachable!("validated i31 operand {other:?}"),
                };
                let v = if *ext == Extend::Signed {
                    ((v << 1) as i32) >> 1
                } else {
                    v as i32
                };
                self.stack.push(Value::I32(v));
            }
            Op::AnyConvertExtern => {
                let r = self.pop_ref().internalize();
                self.stack.push(Value::Ref(r));
            }
            Op::ExternConvertAny => {
                let r = self.pop_ref().externalize();
                self.stack.push(Value::Ref(r));
            }
            other => unreachable!("not a GC op: {other:?}"),
        }
        Ok(())
    }

    /// `Ok(None)` is the -1 a refused grow returns; zeroing the new pages costs fuel like a fill,
    /// and running out of it traps.
    fn memory_grow(&mut self, m: usize, n: u64) -> Result<Option<u64>, Error> {
        let mem = &self.mems[m];
        let old = mem.data.len() as u64 / PAGE;
        let cap = if mem.ty.is64 { 1 << 48 } else { 1 << 16 };
        let Some(new) = old.checked_add(n) else {
            return Ok(None);
        };
        let Some(bytes) = n.checked_mul(PAGE) else {
            return Ok(None);
        };
        if new > mem.ty.max.unwrap_or(cap).min(cap)
            || self.mem_bytes.saturating_add(bytes) > self.limits.memory_bytes
        {
            return Ok(None);
        }
        self.charge_fuel(bytes / 64)?;
        let data = &mut self.mems[m].data;
        if data.try_reserve_exact(bytes as usize).is_err() {
            return Ok(None);
        }
        data.resize((new * PAGE) as usize, 0);
        self.mem_bytes += bytes;
        Ok(Some(old))
    }

    /// As [`Self::memory_grow`].
    fn table_grow(&mut self, t: usize, n: u64, init: Ref) -> Result<Option<u64>, Error> {
        let table = &self.tables[t];
        let old = table.elems.len() as u64;
        let cap = if table.ty.is64 {
            u64::MAX
        } else {
            u64::from(u32::MAX)
        };
        let Some(new) = old.checked_add(n) else {
            return Ok(None);
        };
        if new > table.ty.max.unwrap_or(cap).min(cap)
            || self.table_elems.saturating_add(n) > self.limits.table_elems
        {
            return Ok(None);
        }
        self.charge_fuel(n / 64)?;
        let elems = &mut self.tables[t].elems;
        if elems.try_reserve_exact(n as usize).is_err() {
            return Ok(None);
        }
        elems.resize(new as usize, init);
        self.table_elems += n;
        Ok(Some(old))
    }

    fn load(&mut self, op: u16, m: usize, offset: u64) -> Result<(), Error> {
        let addr = self.pop_u64();
        let size = match op {
            0x2c | 0x2d | 0x30 | 0x31 => 1,
            0x2e | 0x2f | 0x32 | 0x33 => 2,
            0x28 | 0x2a | 0x34 | 0x35 => 4,
            0x29 | 0x2b => 8,
            _ => simd::load_size(op - 0xfd00),
        };
        let start = addr.checked_add(offset).ok_or_else(oob_memory)?;
        let range = span(start, size as u64, self.mems[m].data.len()).ok_or_else(oob_memory)?;
        let b = &self.mems[m].data[range];
        let mut le = [0u8; 16];
        le[..size].copy_from_slice(b);
        let raw = u128::from_le_bytes(le);
        let v = match op {
            0x28 => Value::I32(raw as i32),
            0x29 => Value::I64(raw as i64),
            0x2a => Value::F32(raw as u32),
            0x2b => Value::F64(raw as u64),
            0x2c => Value::I32(i32::from(raw as i8)),
            0x2d => Value::I32(i32::from(raw as u8)),
            0x2e => Value::I32(i32::from(raw as i16)),
            0x2f => Value::I32(i32::from(raw as u16)),
            0x30 => Value::I64(i64::from(raw as i8)),
            0x31 => Value::I64(i64::from(raw as u8)),
            0x32 => Value::I64(i64::from(raw as i16)),
            0x33 => Value::I64(i64::from(raw as u16)),
            0x34 => Value::I64(i64::from(raw as i32)),
            0x35 => Value::I64(i64::from(raw as u32)),
            _ => Value::V128(simd::load(op - 0xfd00, raw)),
        };
        self.stack.push(v);
        Ok(())
    }

    fn store(&mut self, op: u16, m: usize, offset: u64) -> Result<(), Error> {
        let v = self.pop();
        let addr = self.pop_u64();
        let (raw, size): (u128, usize) = match (op, v) {
            (0x36, Value::I32(x)) => (u128::from(x as u32), 4),
            (0x37, Value::I64(x)) => (u128::from(x as u64), 8),
            (0x38, Value::F32(x)) => (u128::from(x), 4),
            (0x39, Value::F64(x)) => (u128::from(x), 8),
            (0x3a, Value::I32(x)) => (u128::from(x as u8), 1),
            (0x3b, Value::I32(x)) => (u128::from(x as u16), 2),
            (0x3c, Value::I64(x)) => (u128::from(x as u8), 1),
            (0x3d, Value::I64(x)) => (u128::from(x as u16), 2),
            (0x3e, Value::I64(x)) => (u128::from(x as u32), 4),
            (_, Value::V128(x)) => (x, 16),
            (op, v) => unreachable!("validated store 0x{op:x} of {v:?}"),
        };
        let start = addr.checked_add(offset).ok_or_else(oob_memory)?;
        let range = span(start, size as u64, self.mems[m].data.len()).ok_or_else(oob_memory)?;
        self.mems[m].data[range].copy_from_slice(&raw.to_le_bytes()[..size]);
        Ok(())
    }

    fn lane_access(&mut self, op: u16, m: usize, offset: u64, lane: u8) -> Result<(), Error> {
        let v = self.pop().v128();
        let addr = self.pop_u64();
        let size = 1usize << ((op - 0x54) % 4);
        let start = addr.checked_add(offset).ok_or_else(oob_memory)?;
        let range = span(start, size as u64, self.mems[m].data.len()).ok_or_else(oob_memory)?;
        let shift = u32::from(lane) * size as u32 * 8;
        let mask = if size == 16 {
            u128::MAX
        } else {
            (1u128 << (size * 8)) - 1
        };
        if op <= 0x57 {
            let mut le = [0u8; 16];
            le[..size].copy_from_slice(&self.mems[m].data[range]);
            let x = u128::from_le_bytes(le);
            self.stack
                .push(Value::V128((v & !(mask << shift)) | (x << shift)));
        } else {
            let x = (v >> shift) & mask;
            self.mems[m].data[range].copy_from_slice(&x.to_le_bytes()[..size]);
        }
        Ok(())
    }

    fn run(&mut self, mut f: Frame, entry: usize) -> Result<(), Error> {
        'frames: loop {
            let inst = f.inst.clone();
            let ops = &inst.module.code[f.func as usize].ops[..];
            let base = f.base as usize;
            let mut pc = f.pc as usize;
            loop {
                if self.fuel == 0 {
                    return Err(Error::out_of_fuel());
                }
                self.fuel -= 1;
                let op = &ops[pc];
                pc += 1;
                match op {
                    Op::Unreachable => return Err(Error::trap("unreachable")),
                    Op::Br(t) => pc = self.branch(base, t),
                    Op::BrIf(t) => {
                        if self.pop().i32() != 0 {
                            pc = self.branch(base, t);
                        }
                    }
                    Op::BrTable(ts) => {
                        let i = self.pop().i32() as u32 as usize;
                        pc = self.branch(base, &ts[i.min(ts.len() - 1)]);
                    }
                    Op::BrOnNull(t) => {
                        if self.stack.last().is_some_and(|v| v.reference().is_null()) {
                            self.stack.pop();
                            pc = self.branch(base, t);
                        }
                    }
                    Op::BrOnNonNull(t) => {
                        if self.stack.last().is_some_and(|v| v.reference().is_null()) {
                            self.stack.pop();
                        } else {
                            pc = self.branch(base, t);
                        }
                    }
                    Op::BrOnCast(t, cast) | Op::BrOnCastFail(t, cast) => {
                        let r = self.stack.last().expect("validated operand").reference();
                        if self.ref_test(r, cast, &inst) == matches!(op, Op::BrOnCast(..)) {
                            pc = self.branch(base, t);
                        }
                    }
                    Op::If(else_pc) => {
                        if self.pop().i32() == 0 {
                            pc = *else_pc as usize;
                        }
                    }
                    Op::Jump(to) => pc = *to as usize,
                    Op::Return => match self.ret(&mut f, entry) {
                        Flow::Done => return Ok(()),
                        _ => continue 'frames,
                    },
                    Op::Call(i) | Op::ReturnCall(i) => {
                        let func = inst.funcs[*i as usize];
                        f.pc = pc as u32;
                        let flow = if matches!(op, Op::Call(_)) {
                            self.call(func, &mut f)?
                        } else {
                            self.tail_call(func, &mut f, entry)?
                        };
                        match flow {
                            Flow::Next => {}
                            Flow::Switch => continue 'frames,
                            Flow::Done => return Ok(()),
                        }
                    }
                    Op::CallIndirect { ty, table } | Op::ReturnCallIndirect { ty, table } => {
                        let i = self.pop_u64();
                        let t = inst.tables[*table as usize] as usize;
                        let func = match self.tables[t].elems.get(i as usize) {
                            _ if i > usize::MAX as u64 => {
                                return Err(Error::trap("undefined element"))
                            }
                            None => return Err(Error::trap("undefined element")),
                            Some(Ref::Null) => return Err(Error::trap("uninitialized element")),
                            Some(Ref::Func(func)) => *func,
                            Some(other) => unreachable!("validated funcref table holds {other:?}"),
                        };
                        let want = inst.module.types.info(*ty)?;
                        if !self.funcs[func as usize].ty.is_sub_of(want) {
                            return Err(Error::trap("indirect call type mismatch"));
                        }
                        f.pc = pc as u32;
                        let flow = if matches!(op, Op::CallIndirect { .. }) {
                            self.call(func, &mut f)?
                        } else {
                            self.tail_call(func, &mut f, entry)?
                        };
                        match flow {
                            Flow::Next => {}
                            Flow::Switch => continue 'frames,
                            Flow::Done => return Ok(()),
                        }
                    }
                    Op::CallRef | Op::ReturnCallRef => {
                        let func = match self.pop_ref() {
                            Ref::Func(func) => func,
                            Ref::Null => return Err(Error::trap("null function reference")),
                            other => unreachable!("validated function reference {other:?}"),
                        };
                        f.pc = pc as u32;
                        let flow = if matches!(op, Op::CallRef) {
                            self.call(func, &mut f)?
                        } else {
                            self.tail_call(func, &mut f, entry)?
                        };
                        match flow {
                            Flow::Next => {}
                            Flow::Switch => continue 'frames,
                            Flow::Done => return Ok(()),
                        }
                    }
                    Op::Throw(t) => {
                        let tag = inst.tags[*t as usize];
                        let n = self.tags[tag as usize]
                            .func()
                            .expect("tag type")
                            .params
                            .len();
                        self.charge_gc(16 + 16 * n as u64)?;
                        let at = self.stack.len() - n;
                        let values = self.stack.drain(at..).collect();
                        let exn = u32::try_from(self.exns.len())
                            .map_err(|_| Error::limit("too many exceptions"))?;
                        self.exns.push(ExnObj { tag, values });
                        f.pc = pc as u32;
                        self.throw(exn, &mut f, entry)?;
                        continue 'frames;
                    }
                    Op::ThrowRef => {
                        let exn = match self.pop_ref() {
                            Ref::Exn(e) => e,
                            Ref::Null => return Err(Error::trap("null exception reference")),
                            other => unreachable!("validated exception reference {other:?}"),
                        };
                        f.pc = pc as u32;
                        self.throw(exn, &mut f, entry)?;
                        continue 'frames;
                    }
                    Op::Drop => {
                        self.stack.pop();
                    }
                    Op::Select => {
                        let c = self.pop().i32();
                        let b = self.pop();
                        if c == 0 {
                            *self.stack.last_mut().expect("validated operand") = b;
                        }
                    }
                    Op::LocalGet(i) => {
                        let v = self.stack[base + *i as usize];
                        self.stack.push(v);
                    }
                    Op::LocalSet(i) => {
                        let v = self.pop();
                        self.stack[base + *i as usize] = v;
                    }
                    Op::LocalTee(i) => {
                        let v = *self.stack.last().expect("validated operand");
                        self.stack[base + *i as usize] = v;
                    }
                    Op::GlobalGet(g) => {
                        let v = self.globals[inst.globals[*g as usize] as usize].value;
                        self.stack.push(v);
                    }
                    Op::GlobalSet(g) => {
                        let v = self.pop();
                        self.globals[inst.globals[*g as usize] as usize].value = v;
                    }
                    Op::TableGet(t) => {
                        let i = self.pop_u64();
                        let t = inst.tables[*t as usize] as usize;
                        let r = *usize::try_from(i)
                            .ok()
                            .and_then(|i| self.tables[t].elems.get(i))
                            .ok_or_else(oob_table)?;
                        self.stack.push(Value::Ref(r));
                    }
                    Op::TableSet(t) => {
                        let r = self.pop_ref();
                        let i = self.pop_u64();
                        let t = inst.tables[*t as usize] as usize;
                        let slot = usize::try_from(i)
                            .ok()
                            .and_then(|i| self.tables[t].elems.get_mut(i))
                            .ok_or_else(oob_table)?;
                        *slot = r;
                    }
                    Op::TableSize(t) => {
                        let t = &self.tables[inst.tables[*t as usize] as usize];
                        let v = address(t.ty.is64, t.elems.len() as u64);
                        self.stack.push(v);
                    }
                    Op::TableGrow(t) => {
                        let n = self.pop_u64();
                        let init = self.pop_ref();
                        let t = inst.tables[*t as usize] as usize;
                        let is64 = self.tables[t].ty.is64;
                        let old = self.table_grow(t, n, init)?.unwrap_or(u64::MAX);
                        self.stack.push(address(is64, old));
                    }
                    Op::TableFill(t) => {
                        let n = self.pop_u64();
                        let r = self.pop_ref();
                        let d = self.pop_u64();
                        let t = inst.tables[*t as usize] as usize;
                        let range = span(d, n, self.tables[t].elems.len()).ok_or_else(oob_table)?;
                        self.charge_fuel(n / 64)?;
                        self.tables[t].elems[range].fill(r);
                    }
                    Op::TableCopy { dst, src } => {
                        let n = self.pop_u64();
                        let s = self.pop_u64();
                        let d = self.pop_u64();
                        let (dt, st) = (
                            inst.tables[*dst as usize] as usize,
                            inst.tables[*src as usize] as usize,
                        );
                        let sr = span(s, n, self.tables[st].elems.len()).ok_or_else(oob_table)?;
                        let dr = span(d, n, self.tables[dt].elems.len()).ok_or_else(oob_table)?;
                        self.charge_fuel(n / 64)?;
                        if dt == st {
                            self.tables[dt].elems.copy_within(sr, dr.start);
                        } else {
                            let part = self.tables[st].elems[sr].to_vec();
                            self.tables[dt].elems[dr].copy_from_slice(&part);
                        }
                    }
                    Op::TableInit { elem, table } => {
                        let n = u64::from(self.pop().i32() as u32);
                        let s = u64::from(self.pop().i32() as u32);
                        let d = self.pop_u64();
                        self.table_init(
                            inst.tables[*table as usize],
                            inst.elems[*elem as usize],
                            d,
                            s,
                            n,
                        )?;
                    }
                    Op::ElemDrop(e) => self.elems[inst.elems[*e as usize] as usize] = Vec::new(),
                    Op::Load { op, mem, offset } => {
                        self.load(*op, inst.mems[*mem as usize] as usize, *offset)?
                    }
                    Op::Store { op, mem, offset } => {
                        self.store(*op, inst.mems[*mem as usize] as usize, *offset)?
                    }
                    Op::LoadLane {
                        op,
                        mem,
                        offset,
                        lane,
                    }
                    | Op::StoreLane {
                        op,
                        mem,
                        offset,
                        lane,
                    } => {
                        self.lane_access(*op, inst.mems[*mem as usize] as usize, *offset, *lane)?
                    }
                    Op::MemorySize(m) => {
                        let m = &self.mems[inst.mems[*m as usize] as usize];
                        let v = address(m.ty.is64, m.data.len() as u64 / PAGE);
                        self.stack.push(v);
                    }
                    Op::MemoryGrow(m) => {
                        let n = self.pop_u64();
                        let m = inst.mems[*m as usize] as usize;
                        let is64 = self.mems[m].ty.is64;
                        let old = self.memory_grow(m, n)?.unwrap_or(u64::MAX);
                        self.stack.push(address(is64, old));
                    }
                    Op::MemoryInit { data, mem } => {
                        let n = u64::from(self.pop().i32() as u32);
                        let s = u64::from(self.pop().i32() as u32);
                        let d = self.pop_u64();
                        self.memory_init(
                            inst.mems[*mem as usize],
                            inst.datas[*data as usize],
                            d,
                            s,
                            n,
                        )?;
                    }
                    Op::DataDrop(d) => {
                        self.datas[inst.datas[*d as usize] as usize] = Arc::from([]);
                    }
                    Op::MemoryCopy { dst, src } => {
                        let n = self.pop_u64();
                        let s = self.pop_u64();
                        let d = self.pop_u64();
                        let (dm, sm) = (
                            inst.mems[*dst as usize] as usize,
                            inst.mems[*src as usize] as usize,
                        );
                        let sr = span(s, n, self.mems[sm].data.len()).ok_or_else(oob_memory)?;
                        let dr = span(d, n, self.mems[dm].data.len()).ok_or_else(oob_memory)?;
                        self.charge_fuel(n / 64)?;
                        if dm == sm {
                            self.mems[dm].data.copy_within(sr, dr.start);
                        } else {
                            let part = self.mems[sm].data[sr].to_vec();
                            self.mems[dm].data[dr].copy_from_slice(&part);
                        }
                    }
                    Op::MemoryFill(m) => {
                        let n = self.pop_u64();
                        let v = self.pop().i32() as u8;
                        let d = self.pop_u64();
                        let m = inst.mems[*m as usize] as usize;
                        let range = span(d, n, self.mems[m].data.len()).ok_or_else(oob_memory)?;
                        self.charge_fuel(n / 64)?;
                        self.mems[m].data[range].fill(v);
                    }
                    Op::Const(c) => self.stack.push(const_value(*c)),
                    Op::Num(n) => num::exec(*n, &mut self.stack)?,
                    Op::Simd(n) => simd::exec(*n, &mut self.stack),
                    Op::SimdLane(n, lane) => simd::lane(*n, *lane, &mut self.stack),
                    Op::Shuffle(lanes) => simd::shuffle(lanes, &mut self.stack),
                    Op::RefNull => self.stack.push(Value::Ref(Ref::Null)),
                    Op::RefIsNull => {
                        let r = self.pop_ref();
                        self.stack.push(Value::I32(i32::from(r.is_null())));
                    }
                    Op::RefFunc(i) => self
                        .stack
                        .push(Value::Ref(Ref::Func(inst.funcs[*i as usize]))),
                    Op::RefEq => {
                        let b = self.pop_ref();
                        let a = self.pop_ref();
                        self.stack.push(Value::I32(i32::from(a == b)));
                    }
                    Op::RefAsNonNull => {
                        if self.stack.last().is_some_and(|v| v.reference().is_null()) {
                            return Err(Error::trap("null reference"));
                        }
                    }
                    Op::RefTest(cast) => {
                        let r = self.pop_ref();
                        let hit = self.ref_test(r, cast, &inst);
                        self.stack.push(Value::I32(i32::from(hit)));
                    }
                    Op::RefCast(cast) => {
                        let r = self.stack.last().expect("validated operand").reference();
                        if !self.ref_test(r, cast, &inst) {
                            return Err(Error::trap("cast failure"));
                        }
                    }
                    other => self.gc_op(&inst, other)?,
                }
            }
        }
    }
}

fn const_value(c: ConstValue) -> Value {
    match c {
        ConstValue::I32(v) => Value::I32(v),
        ConstValue::I64(v) => Value::I64(v),
        ConstValue::F32(v) => Value::F32(v),
        ConstValue::F64(v) => Value::F64(v),
        ConstValue::V128(v) => Value::V128(v),
    }
}
