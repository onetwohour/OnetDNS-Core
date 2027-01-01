//! Calls do not recurse on the host stack: callers wait in `frames`.

mod call;
mod gc;
mod image;
mod instantiate;
mod memory;
mod table;

use std::sync::Arc;

use super::module::{ExportKind, Module};
use super::op::Op;
use super::types::TypeInfo;
use super::value::{Ref, Value};
use super::{num, simd, Error};
use crate::wasmrt::types::GlobalType;
use gc::Objects;
use memory::{MemInst, Page, Shared};
use table::TableInst;

pub use image::{Call, Guest, Image};

pub type HostFunc = Arc<dyn Fn(&[Value]) -> Result<Vec<Value>, Error> + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extern {
    Func(u32),
    Table(u32),
    Memory(u32),
    Global(u32),
    Tag(u32),
}

struct InstData {
    module: Arc<Module>,
    funcs: Box<[u32]>,
    tables: Box<[u32]>,
    mems: Box<[u32]>,
    globals: Box<[u32]>,
    tags: Box<[u32]>,
    elems: usize,
    datas: usize,
}

enum FuncKind {
    Wasm { inst: u32, index: u32 },
    Host(HostFunc),
}

struct FuncInst {
    ty: &'static TypeInfo,
    kind: FuncKind,
}

struct Linked {
    funcs: Vec<FuncInst>,
    tags: Vec<&'static TypeInfo>,
    globals: Vec<GlobalType>,
    elems: Vec<Box<[Ref]>>,
    instances: Vec<InstData>,
    pages: Vec<Page>,
}

#[derive(Clone, Default)]
struct Settled {
    tables: Vec<TableInst>,
    dropped_elems: Vec<bool>,
    dropped_datas: Vec<bool>,
    objects: Objects,
}

#[derive(Clone, Copy)]
struct Frame {
    func: u32,
    pc: u32,
    results: u32,
    base: usize,
}

#[derive(Clone, Default)]
struct State {
    mems: Vec<MemInst>,
    pages: Vec<Page>,
    taken: Vec<Shared>,
    globals: Vec<Value>,
    settled: Arc<Settled>,
    heap: Objects,
    stack: Vec<Value>,
    frames: Vec<Frame>,
    fuel: u64,
}

pub struct Store {
    linked: Linked,
    state: State,
}

fn address(is64: bool, v: u64) -> Value {
    if is64 {
        Value::I64(v as i64)
    } else {
        Value::I32(v as u32 as i32)
    }
}

fn units_for<T>(items: usize) -> u64 {
    (items as u64).saturating_mul(size_of::<T>() as u64) / 64
}

fn room<T>(items: &Vec<T>) -> usize {
    items.capacity() * size_of::<T>()
}

enum Flow {
    Next,
    Switch,
    Done,
}

impl Store {
    pub fn new(fuel: u64) -> Store {
        Store {
            linked: Linked {
                funcs: Vec::new(),
                tags: Vec::new(),
                globals: Vec::new(),
                elems: Vec::new(),
                instances: Vec::new(),
                pages: vec![memory::ZERO],
            },
            state: State {
                fuel,
                ..State::default()
            },
        }
    }

    pub fn set_fuel(&mut self, fuel: u64) {
        self.state.fuel = fuel;
    }

    pub fn export(&self, instance: u32, name: &str) -> Option<Extern> {
        self.linked.export(instance, name)
    }

    pub fn global_value(&self, g: u32) -> Value {
        self.state.globals[g as usize]
    }

    pub fn host_func(&mut self, ty: &'static TypeInfo, f: HostFunc) -> u32 {
        self.linked.funcs.push(FuncInst {
            ty,
            kind: FuncKind::Host(f),
        });
        (self.linked.funcs.len() - 1) as u32
    }

    pub fn invoke(&mut self, func: u32, args: &[Value]) -> Result<&[Value], Error> {
        self.state.invoke(&self.linked, func, args)
    }
}

impl Linked {
    fn export(&self, instance: u32, name: &str) -> Option<Extern> {
        let instance = &self.instances[instance as usize];
        let export = instance.module.export(name)?;
        let index = export.index as usize;
        Some(match export.kind {
            ExportKind::Func => Extern::Func(instance.funcs[index]),
            ExportKind::Table => Extern::Table(instance.tables[index]),
            ExportKind::Memory => Extern::Memory(instance.mems[index]),
            ExportKind::Global => Extern::Global(instance.globals[index]),
            ExportKind::Tag => Extern::Tag(instance.tags[index]),
        })
    }

    fn bytes(&self) -> usize {
        room(&self.funcs)
            + room(&self.tags)
            + room(&self.globals)
            + room(&self.elems)
            + room(&self.instances)
            + self
                .elems
                .iter()
                .map(|elem| size_of_val(&**elem))
                .sum::<usize>()
            + self.instances.iter().map(InstData::bytes).sum::<usize>()
            + room(&self.pages)
    }
}

impl InstData {
    fn bytes(&self) -> usize {
        let indices = [
            &self.funcs,
            &self.tables,
            &self.mems,
            &self.globals,
            &self.tags,
        ];
        indices
            .iter()
            .map(|index| size_of_val(&***index))
            .sum::<usize>()
    }
}

impl Settled {
    fn units(&self) -> u64 {
        let tables = self.tables.iter();
        tables
            .map(|table| units_for::<Ref>(table.elems.len()))
            .sum::<u64>()
            + units_for::<TableInst>(self.tables.len())
            + units_for::<bool>(self.dropped_elems.len() + self.dropped_datas.len())
            + self.objects.units()
    }

    fn bytes(&self) -> usize {
        let tables = self.tables.iter();
        2 * size_of::<usize>()
            + size_of::<Self>()
            + tables.map(|table| room(&table.elems)).sum::<usize>()
            + room(&self.tables)
            + room(&self.dropped_elems)
            + room(&self.dropped_datas)
            + self.objects.bytes()
    }
}

impl State {
    fn bytes(&self) -> usize {
        self.mems.iter().map(|mem| room(&mem.map)).sum::<usize>()
            + room(&self.mems)
            + room(&self.pages)
            + room(&self.taken)
            + room(&self.globals)
            + self.heap.bytes()
            + room(&self.stack)
            + room(&self.frames)
    }

    fn charge(&mut self, units: u64) -> Result<(), Error> {
        if units > self.fuel {
            self.fuel = 0;
            return Err(Error::out_of_fuel());
        }
        self.fuel -= units;
        Ok(())
    }

    fn charge_for<T>(&mut self, items: usize) -> Result<(), Error> {
        self.charge(units_for::<T>(items))
    }

    fn settled_mut(&mut self) -> Result<&mut Settled, Error> {
        if Arc::get_mut(&mut self.settled).is_none() {
            self.charge(self.settled.units())?;
        }
        Ok(Arc::make_mut(&mut self.settled))
    }

    fn pop(&mut self) -> Value {
        self.stack.pop().expect("validated operand")
    }

    fn pop_u64(&mut self) -> u64 {
        self.pop().address()
    }

    fn pop_len(&mut self) -> usize {
        self.pop().i32() as u32 as usize
    }

    fn pop_ref(&mut self) -> Ref {
        self.pop().reference()
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the interpreter loop: one arm per opcode, with pc and the frame in locals"
    )]
    fn run(&mut self, linked: &Linked, mut f: Frame) -> Result<(), Error> {
        'frames: loop {
            let (inst, code) = linked.body(f.func);
            let ops = &code.ops[..];
            let base = f.base;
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
                    Op::Br(t) => pc = self.branch(base, t)?,
                    Op::BrIf(t) => {
                        if self.pop().i32() != 0 {
                            pc = self.branch(base, t)?;
                        }
                    }
                    Op::BrTable { first, last } => {
                        let i = self.pop().i32() as u32;
                        let to = first.saturating_add(i).min(*last);
                        pc = self.branch(base, &code.targets[to as usize])?;
                    }
                    Op::BrOnNull(t) => {
                        if self.stack.last().is_some_and(|v| v.reference().is_null()) {
                            self.stack.pop();
                            pc = self.branch(base, t)?;
                        }
                    }
                    Op::BrOnNonNull(t) => {
                        if self.stack.last().is_some_and(|v| v.reference().is_null()) {
                            self.stack.pop();
                        } else {
                            pc = self.branch(base, t)?;
                        }
                    }
                    Op::BrOnCast(to) | Op::BrOnCastFail(to) => {
                        let (t, cast) = &**to;
                        let r = self.stack.last().expect("validated operand").reference();
                        let hit = self.ref_test(linked, r, cast);
                        if hit == matches!(op, Op::BrOnCast(_)) {
                            pc = self.branch(base, t)?;
                        }
                    }
                    Op::If(else_pc) => {
                        if self.pop().i32() == 0 {
                            pc = *else_pc as usize;
                        }
                    }
                    Op::Jump(to) => pc = *to as usize,
                    Op::Return => match self.ret(&mut f)? {
                        Flow::Done => return Ok(()),
                        _ => continue 'frames,
                    },
                    Op::Call(_)
                    | Op::CallIndirect { .. }
                    | Op::CallRef
                    | Op::ReturnCall(_)
                    | Op::ReturnCallIndirect { .. }
                    | Op::ReturnCallRef => {
                        f.pc = pc as u32;
                        match self.call(linked, inst, op, &mut f)? {
                            Flow::Next => {}
                            Flow::Switch => continue 'frames,
                            Flow::Done => return Ok(()),
                        }
                    }
                    Op::Throw(t) => {
                        f.pc = pc as u32;
                        let exn = self.new_exception(linked, inst.tags[*t as usize])?;
                        self.throw(linked, exn, &mut f)?;
                        continue 'frames;
                    }
                    Op::ThrowRef => {
                        let exn = match self.pop_ref() {
                            Ref::Exn(e) => e,
                            Ref::Null => return Err(Error::trap("null exception reference")),
                            other => unreachable!("validated exception reference {other:?}"),
                        };
                        f.pc = pc as u32;
                        self.throw(linked, exn, &mut f)?;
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
                        let v = self.globals[inst.globals[*g as usize] as usize];
                        self.stack.push(v);
                    }
                    Op::GlobalSet(g) => {
                        let v = self.pop();
                        self.globals[inst.globals[*g as usize] as usize] = v;
                    }
                    Op::Load { op, mem, offset } => {
                        self.load(linked, *op, inst.mems[*mem as usize] as usize, *offset)?
                    }
                    Op::Store { op, mem, offset } => {
                        self.store(linked, *op, inst.mems[*mem as usize] as usize, *offset)?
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
                        let m = inst.mems[*mem as usize] as usize;
                        self.lane_access(linked, *op, m, *offset, *lane)?
                    }
                    Op::MemorySize(_)
                    | Op::MemoryGrow(_)
                    | Op::MemoryInit { .. }
                    | Op::DataDrop(_)
                    | Op::MemoryCopy { .. }
                    | Op::MemoryFill(_) => self.memory_op(linked, inst, op)?,
                    Op::TableGet(_)
                    | Op::TableSet(_)
                    | Op::TableSize(_)
                    | Op::TableGrow(_)
                    | Op::TableFill(_)
                    | Op::TableCopy { .. }
                    | Op::TableInit { .. }
                    | Op::ElemDrop(_) => self.table_op(linked, inst, op)?,
                    Op::I32(v) => self.stack.push(Value::I32(*v)),
                    Op::I64(v) => self.stack.push(Value::I64(*v)),
                    Op::F32(v) => self.stack.push(Value::F32(*v)),
                    Op::F64(v) => self.stack.push(Value::F64(*v)),
                    Op::V128(v) => self.stack.push(Value::V128(**v)),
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
                        let hit = self.ref_test(linked, r, cast);
                        self.stack.push(Value::I32(i32::from(hit)));
                    }
                    Op::RefCast(cast) => {
                        let r = self.stack.last().expect("validated operand").reference();
                        if !self.ref_test(linked, r, cast) {
                            return Err(Error::trap("cast failure"));
                        }
                    }
                    other => self.gc_op(linked, inst, other)?,
                }
            }
        }
    }
}
