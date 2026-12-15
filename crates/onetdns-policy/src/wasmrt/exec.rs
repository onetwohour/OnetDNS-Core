//! The store and the interpreter loop.
//!
//! Calls do not recurse on the host stack: callers wait in `frames` while the callee runs in the
//! same loop, so call depth is a counter, tail calls replace a frame, and an exception unwinds by
//! popping frames until a `try_table` region of a frame matches.

mod call;
mod gc;
mod instantiate;
mod memory;

use std::collections::HashMap;
use std::sync::Arc;

use super::module::{GlobalType, MemType, Module, TableType, PAGE};
use super::op::{ConstValue, Op};
use super::types::TypeInfo;
use super::value::{Ref, Value};
use super::{num, simd, Error};
use gc::{ArrayObj, StructObj};
use memory::{oob_memory, oob_table, span};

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

fn address(is64: bool, v: u64) -> Value {
    if is64 {
        Value::I64(v as i64)
    } else {
        Value::I32(v as u32 as i32)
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

    fn pop(&mut self) -> Value {
        self.stack.pop().expect("validated operand")
    }

    fn pop_u64(&mut self) -> u64 {
        self.pop().address()
    }

    fn pop_ref(&mut self) -> Ref {
        self.pop().reference()
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the interpreter loop: one arm per opcode, with pc and the frame in locals"
    )]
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
