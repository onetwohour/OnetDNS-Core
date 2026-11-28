//! Validates function bodies and constant expressions and translates them into `Op`s.
//!
//! The checks follow the algorithm in the specification's appendix: an operand stack whose
//! entries may be unknown in unreachable code, a stack of control frames, and per-local
//! initialization for locals that have no default.

use super::module::{block_type, heap_type, val_type, GlobalType, MemType, TableType};
use super::op::{Cast, Catch, CatchKind, Code, ConstValue, Extend, Op, Target, TryRegion};
use super::reader::Reader;
use super::types::{
    self, CompType, FieldType, HeapType, RefType, StorageType, TypeId, TypeInfo, Types, ValType,
};
use super::Error;
use std::collections::HashMap;

const MAX_LOCALS: usize = 50_000;
const MAX_BR_TABLE: u32 = 1_000_000;
const MAX_ARRAY_NEW_FIXED: u32 = 10_000;

use ValType::{F32, F64, I32, I64, V128};

/// A module's types, by type index and by canonical id.
pub(crate) struct TypeMap {
    pub by_index: Vec<&'static TypeInfo>,
    by_id: HashMap<TypeId, &'static TypeInfo>,
}

impl TypeMap {
    pub(crate) fn new() -> Self {
        TypeMap {
            by_index: Vec::new(),
            by_id: HashMap::new(),
        }
    }

    pub(crate) fn push(&mut self, info: &'static TypeInfo) {
        self.by_id.entry(info.id).or_insert(info);
        self.by_index.push(info);
    }

    pub(crate) fn len(&self) -> usize {
        self.by_index.len()
    }

    pub(crate) fn info(&self, index: u32) -> Result<&'static TypeInfo, Error> {
        self.by_index
            .get(index as usize)
            .copied()
            .ok_or_else(|| Error::invalid("unknown type"))
    }

    pub(crate) fn heap(&self, index: u32) -> Result<HeapType, Error> {
        Ok(HeapType::Def(self.info(index)?.id))
    }

    pub(crate) fn func(&self, index: u32) -> Result<&'static types::FuncType, Error> {
        self.info(index)?
            .func()
            .ok_or_else(|| Error::invalid("type mismatch: not a function type"))
    }
}

impl Types for TypeMap {
    fn get(&self, id: TypeId) -> &TypeInfo {
        self.by_id
            .get(&id)
            .copied()
            .unwrap_or_else(|| types::lookup(id))
    }
}

/// What a body or expression may refer to.
pub(crate) struct Ctx<'a> {
    pub types: &'a TypeMap,
    /// The type index of each function, imports first.
    pub funcs: &'a [u32],
    pub tables: &'a [TableType],
    pub mems: &'a [MemType],
    pub globals: &'a [GlobalType],
    pub tags: &'a [u32],
    pub elems: &'a [RefType],
    pub data_count: Option<u32>,
    /// Functions a `ref.func` in a body may name: those the module mentions outside bodies.
    pub refs: &'a [bool],
}

impl Ctx<'_> {
    fn func_type(&self, f: u32) -> Result<&types::FuncType, Error> {
        let ty = *self
            .funcs
            .get(f as usize)
            .ok_or_else(|| Error::invalid("unknown function"))?;
        self.types.func(ty)
    }

    fn table(&self, t: u32) -> Result<&TableType, Error> {
        self.tables
            .get(t as usize)
            .ok_or_else(|| Error::invalid("unknown table"))
    }

    fn mem(&self, m: u32) -> Result<&MemType, Error> {
        self.mems
            .get(m as usize)
            .ok_or_else(|| Error::invalid("unknown memory"))
    }

    fn tag_type(&self, t: u32) -> Result<&types::FuncType, Error> {
        let ty = *self
            .tags
            .get(t as usize)
            .ok_or_else(|| Error::invalid("unknown tag"))?;
        self.types.func(ty)
    }

    fn data(&self, d: u32) -> Result<(), Error> {
        match self.data_count {
            None => Err(Error::malformed("data count section required")),
            Some(n) if d >= n => Err(Error::invalid("unknown data segment")),
            Some(_) => Ok(()),
        }
    }

    fn elem(&self, e: u32) -> Result<RefType, Error> {
        self.elems
            .get(e as usize)
            .copied()
            .ok_or_else(|| Error::invalid("unknown elem segment"))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Block,
    Loop,
    If,
    Else,
    TryTable,
    Function,
}

#[derive(Clone, Copy)]
enum Fixup {
    Op(usize),
    Table(usize, usize),
    Catch(usize, usize),
}

struct Frame {
    kind: Kind,
    params: Box<[ValType]>,
    results: Box<[ValType]>,
    height: usize,
    unreachable: bool,
    init_height: usize,
    start_pc: u32,
    fixups: Vec<Fixup>,
    /// The `If` op of an `if` frame, or the region of a `try_table`.
    marker: usize,
}

/// In a constant expression: how many globals are visible. Those must be immutable.
struct ConstRules {
    globals: usize,
}

struct Compiler<'c, 'r, 'd> {
    ctx: &'c Ctx<'c>,
    r: &'r mut Reader<'d>,
    vals: Vec<Option<ValType>>,
    ctrls: Vec<Frame>,
    locals: Vec<ValType>,
    inits: Vec<bool>,
    set_locals: Vec<u32>,
    ops: Vec<Op>,
    regions: Vec<TryRegion>,
    max_height: usize,
    constant: Option<ConstRules>,
    results: Box<[ValType]>,
    /// How many ops the body may translate to.
    budget: usize,
}

fn mismatch() -> Error {
    Error::invalid("type mismatch")
}

fn ref_of(nullable: bool, heap: HeapType) -> ValType {
    ValType::Ref(RefType { nullable, heap })
}

/// Validates the body of a function of type `ty`.
/// Validates the body of a function of type `ty`, translating it into at most `budget` ops.
pub(crate) fn function(ctx: &Ctx<'_>, ty: u32, body: &[u8], budget: usize) -> Result<Code, Error> {
    let func = ctx.types.func(ty)?.clone();
    let mut r = Reader::new(body);
    let mut locals: Vec<ValType> = func.params.to_vec();
    let mut inits = vec![true; locals.len()];
    let groups = r.u32()?;
    let mut decls = Vec::new();
    let mut total: u64 = 0;
    for _ in 0..groups {
        let n = r.u32()?;
        total += u64::from(n);
        if total > u64::from(u32::MAX) {
            return Err(Error::malformed("too many locals"));
        }
        decls.push((n, val_type(&mut r, &|i| ctx.types.heap(i))?));
    }
    if total as usize + func.params.len() > MAX_LOCALS {
        return Err(Error::limit("too many locals"));
    }
    for (n, t) in decls {
        locals.extend(std::iter::repeat_n(t, n as usize));
        inits.extend(std::iter::repeat_n(t.is_defaultable(), n as usize));
    }
    let extra: Box<[ValType]> = locals[func.params.len()..].into();
    let mut c = Compiler {
        ctx,
        r: &mut r,
        vals: Vec::new(),
        ctrls: Vec::new(),
        locals,
        inits,
        set_locals: Vec::new(),
        ops: Vec::new(),
        regions: Vec::new(),
        max_height: 0,
        constant: None,
        results: func.results.clone(),
        budget,
    };
    c.run(func.results.clone())?;
    if !c.r.done() {
        return Err(Error::malformed(
            "section size mismatch: data after the function's end",
        ));
    }
    let max_height = u32::try_from(c.max_height).map_err(|_| Error::limit("function too large"))?;
    Ok(Code {
        locals: extra,
        ops: c.ops.into(),
        regions: c.regions.into(),
        max_height,
    })
}

/// Validates a constant expression of type `expected` that ends the reader's current item. Only
/// the first `globals` globals are visible.
pub(crate) fn constant(
    ctx: &Ctx<'_>,
    r: &mut Reader<'_>,
    expected: ValType,
    globals: usize,
) -> Result<Code, Error> {
    let mut c = Compiler {
        ctx,
        r,
        vals: Vec::new(),
        ctrls: Vec::new(),
        locals: Vec::new(),
        inits: Vec::new(),
        set_locals: Vec::new(),
        ops: Vec::new(),
        regions: Vec::new(),
        max_height: 0,
        constant: Some(ConstRules { globals }),
        results: Box::new([expected]),
        budget: usize::MAX,
    };
    c.run(Box::new([expected]))?;
    Ok(Code {
        locals: Box::new([]),
        ops: c.ops.into(),
        regions: Box::new([]),
        max_height: c.max_height as u32,
    })
}

impl<'c> Compiler<'c, '_, '_> {
    fn run(&mut self, results: Box<[ValType]>) -> Result<(), Error> {
        self.push_ctrl(Kind::Function, Box::new([]), results);
        while !self.ctrls.is_empty() {
            let op = self.r.byte()?;
            self.instr(op)?;
            if self.ops.len() > self.budget {
                return Err(Error::limit("module has too many instructions"));
            }
        }
        Ok(())
    }

    fn types(&self) -> &'c TypeMap {
        self.ctx.types
    }

    fn sub(&self, a: ValType, b: ValType) -> bool {
        types::val_sub(self.types(), a, b)
    }

    fn push(&mut self, t: ValType) {
        self.vals.push(Some(t));
        self.max_height = self.max_height.max(self.vals.len());
    }

    fn push_opt(&mut self, t: Option<ValType>) {
        self.vals.push(t);
        self.max_height = self.max_height.max(self.vals.len());
    }

    fn pop(&mut self) -> Result<Option<ValType>, Error> {
        let frame = self.ctrls.last().expect("a frame");
        if self.vals.len() == frame.height {
            if frame.unreachable {
                return Ok(None);
            }
            return Err(mismatch());
        }
        Ok(self.vals.pop().expect("above the frame height"))
    }

    fn pop_expect(&mut self, expected: ValType) -> Result<Option<ValType>, Error> {
        let actual = self.pop()?;
        if let Some(a) = actual {
            if !self.sub(a, expected) {
                return Err(mismatch());
            }
        }
        Ok(actual)
    }

    /// A reference of any type; `None` in unreachable code.
    fn pop_ref(&mut self) -> Result<Option<RefType>, Error> {
        match self.pop()? {
            None => Ok(None),
            Some(ValType::Ref(r)) => Ok(Some(r)),
            Some(_) => Err(mismatch()),
        }
    }

    fn pop_vals(&mut self, ts: &[ValType]) -> Result<Vec<Option<ValType>>, Error> {
        let mut out = vec![None; ts.len()];
        for (i, t) in ts.iter().enumerate().rev() {
            out[i] = self.pop_expect(*t)?;
        }
        Ok(out)
    }

    fn push_vals(&mut self, ts: &[ValType]) {
        for t in ts {
            self.push(*t);
        }
    }

    fn push_ctrl(&mut self, kind: Kind, params: Box<[ValType]>, results: Box<[ValType]>) {
        let height = self.vals.len();
        let frame = Frame {
            kind,
            params: params.clone(),
            results,
            height,
            unreachable: false,
            init_height: self.set_locals.len(),
            start_pc: self.ops.len() as u32,
            fixups: Vec::new(),
            marker: 0,
        };
        self.ctrls.push(frame);
        self.push_vals(&params);
    }

    fn pop_ctrl(&mut self) -> Result<Frame, Error> {
        let results = self.ctrls.last().expect("a frame").results.clone();
        self.pop_vals(&results)?;
        let frame = self.ctrls.pop().expect("a frame");
        if self.vals.len() != frame.height {
            return Err(mismatch());
        }
        for local in self.set_locals.drain(frame.init_height..) {
            self.inits[local as usize] = false;
        }
        Ok(frame)
    }

    fn unreachable(&mut self) {
        let frame = self.ctrls.last_mut().expect("a frame");
        self.vals.truncate(frame.height);
        frame.unreachable = true;
    }

    fn frame(&self, depth: u32) -> Result<&Frame, Error> {
        let n = self.ctrls.len();
        (depth as usize)
            .checked_add(1)
            .and_then(|d| n.checked_sub(d))
            .map(|i| &self.ctrls[i])
            .ok_or_else(|| Error::invalid("unknown label"))
    }

    fn label_types(&self, depth: u32) -> Result<Box<[ValType]>, Error> {
        let f = self.frame(depth)?;
        Ok(if f.kind == Kind::Loop {
            f.params.clone()
        } else {
            f.results.clone()
        })
    }

    fn nlocals(&self) -> u32 {
        self.locals.len() as u32
    }

    /// A branch to label `depth`; a forward target is patched when the label's block ends.
    fn target(&mut self, depth: u32, fixup: Fixup) -> Result<Target, Error> {
        let keep = self.label_types(depth)?.len() as u32;
        let nlocals = self.nlocals();
        let n = self.ctrls.len();
        let frame = &mut self.ctrls[n - 1 - depth as usize];
        let height = nlocals + frame.height as u32;
        let pc = if frame.kind == Kind::Loop {
            frame.start_pc
        } else {
            frame.fixups.push(fixup);
            u32::MAX
        };
        Ok(Target { pc, keep, height })
    }

    fn emit(&mut self, op: Op) {
        self.ops.push(op);
    }

    fn patch(&mut self, fixup: Fixup, pc: u32) {
        match fixup {
            Fixup::Op(i) => match &mut self.ops[i] {
                Op::Br(t)
                | Op::BrIf(t)
                | Op::BrOnNull(t)
                | Op::BrOnNonNull(t)
                | Op::BrOnCast(t, _)
                | Op::BrOnCastFail(t, _) => t.pc = pc,
                Op::If(to) | Op::Jump(to) => *to = pc,
                _ => unreachable!("only branches are patched"),
            },
            Fixup::Table(i, slot) => {
                if let Op::BrTable(ts) = &mut self.ops[i] {
                    ts[slot].pc = pc;
                }
            }
            Fixup::Catch(region, c) => self.regions[region].catches[c].target.pc = pc,
        }
    }

    fn not_constant(&self) -> Result<(), Error> {
        if self.constant.is_some() {
            return Err(Error::invalid("constant expression required"));
        }
        Ok(())
    }

    fn heap_type(&mut self) -> Result<HeapType, Error> {
        let types = self.ctx.types;
        heap_type(self.r, &|i| types.heap(i))
    }

    fn val_type(&mut self) -> Result<ValType, Error> {
        let types = self.ctx.types;
        val_type(self.r, &|i| types.heap(i))
    }

    fn block_type(&mut self) -> Result<(Box<[ValType]>, Box<[ValType]>), Error> {
        let types = self.ctx.types;
        block_type(self.r, types)
    }

    fn mem_addr(&self, m: u32) -> Result<ValType, Error> {
        Ok(if self.ctx.mem(m)?.is64 { I64 } else { I32 })
    }

    fn table_addr(&self, t: u32) -> Result<ValType, Error> {
        Ok(if self.ctx.table(t)?.is64 { I64 } else { I32 })
    }

    /// Reads a memory argument whose access is `2^max_align` bytes wide.
    fn memarg(&mut self, max_align: u32) -> Result<(u32, u64, ValType), Error> {
        let flags = self.r.u32()?;
        let mem = if flags & 0x40 != 0 { self.r.u32()? } else { 0 };
        let align = flags & !0x40;
        let offset = self.r.u64()?;
        let at = self.mem_addr(mem)?;
        if align >= 64 {
            return Err(Error::malformed("malformed memop flags"));
        }
        if align > max_align {
            return Err(Error::invalid("alignment must not be larger than natural"));
        }
        if at == I32 && offset > u64::from(u32::MAX) {
            return Err(Error::invalid("offset out of range"));
        }
        Ok((mem, offset, at))
    }

    fn type_index(&mut self) -> Result<u32, Error> {
        let i = self.r.u32()?;
        self.types().info(i)?;
        Ok(i)
    }

    fn struct_fields(&self, ty: u32) -> Result<Box<[FieldType]>, Error> {
        match &self.types().info(ty)?.sub.comp {
            CompType::Struct(f) => Ok(f.clone()),
            _ => Err(Error::invalid("type mismatch: not a struct type")),
        }
    }

    fn array_elem(&self, ty: u32) -> Result<FieldType, Error> {
        self.types()
            .info(ty)?
            .element()
            .ok_or_else(|| Error::invalid("type mismatch: not an array type"))
    }

    fn def_ref(&self, ty: u32, nullable: bool) -> Result<ValType, Error> {
        Ok(ref_of(nullable, self.types().heap(ty)?))
    }

    fn check_call_results(&self, results: &[ValType]) -> Result<(), Error> {
        let mine = self.results.clone();
        if results.len() != mine.len()
            || results
                .iter()
                .zip(mine.iter())
                .any(|(a, b)| !self.sub(*a, *b))
        {
            return Err(mismatch());
        }
        Ok(())
    }

    fn instr(&mut self, op: u8) -> Result<(), Error> {
        self.translate(op)?;
        // After decoding, so an opcode that does not exist is malformed rather than non-constant.
        match op {
            0x0b | 0x41 | 0x42 | 0x43 | 0x44 | 0x23 | 0xd0 | 0xd2 | 0x6a | 0x6b | 0x6c | 0x7c
            | 0x7d | 0x7e | 0xfb | 0xfd => Ok(()),
            _ => self.not_constant(),
        }
    }

    fn translate(&mut self, op: u8) -> Result<(), Error> {
        match op {
            0x00 => {
                self.emit(Op::Unreachable);
                self.unreachable();
            }
            0x01 => {}
            0x02 | 0x03 => {
                let (params, results) = self.block_type()?;
                self.pop_vals(&params)?;
                let kind = if op == 0x02 { Kind::Block } else { Kind::Loop };
                self.push_ctrl(kind, params, results);
            }
            0x04 => {
                let (params, results) = self.block_type()?;
                self.pop_expect(I32)?;
                self.pop_vals(&params)?;
                let at = self.ops.len();
                self.emit(Op::If(u32::MAX));
                self.push_ctrl(Kind::If, params, results);
                self.ctrls.last_mut().expect("a frame").marker = at;
            }
            0x05 => {
                if self.ctrls.last().map(|f| f.kind) != Some(Kind::If) {
                    return Err(Error::malformed("else without if"));
                }
                let frame = self.pop_ctrl()?;
                let jump = self.ops.len();
                self.emit(Op::Jump(u32::MAX));
                let else_pc = self.ops.len() as u32;
                self.patch(Fixup::Op(frame.marker), else_pc);
                self.push_ctrl(Kind::Else, frame.params.clone(), frame.results.clone());
                let f = self.ctrls.last_mut().expect("a frame");
                f.fixups = frame.fixups;
                f.fixups.push(Fixup::Op(jump));
            }
            0x0b => self.end()?,
            0x0c => {
                let depth = self.r.u32()?;
                let at = self.ops.len();
                let target = self.target(depth, Fixup::Op(at))?;
                let types = self.label_types(depth)?;
                self.pop_vals(&types)?;
                self.emit(Op::Br(target));
                self.unreachable();
            }
            0x0d => {
                let depth = self.r.u32()?;
                self.pop_expect(I32)?;
                let at = self.ops.len();
                let target = self.target(depth, Fixup::Op(at))?;
                let types = self.label_types(depth)?;
                self.pop_vals(&types)?;
                self.push_vals(&types);
                self.emit(Op::BrIf(target));
            }
            0x0e => {
                let n = self.r.count(MAX_BR_TABLE, "br_table targets")?;
                let mut depths = Vec::with_capacity(n as usize + 1);
                for _ in 0..=n {
                    depths.push(self.r.u32()?);
                }
                self.pop_expect(I32)?;
                let default = *depths.last().expect("the default");
                let arity = self.label_types(default)?.len();
                let at = self.ops.len();
                let mut targets = Vec::with_capacity(depths.len());
                for (slot, depth) in depths.iter().enumerate() {
                    let types = self.label_types(*depth)?;
                    if types.len() != arity {
                        return Err(mismatch());
                    }
                    let popped = self.pop_vals(&types)?;
                    for t in popped {
                        self.push_opt(t);
                    }
                    targets.push(self.target(*depth, Fixup::Table(at, slot))?);
                }
                let types = self.label_types(default)?;
                self.pop_vals(&types)?;
                self.emit(Op::BrTable(targets.into()));
                self.unreachable();
            }
            0x0f => {
                let results = self.results.clone();
                self.pop_vals(&results)?;
                self.emit(Op::Return);
                self.unreachable();
            }
            0x10 => {
                let f = self.r.u32()?;
                let ty = self.ctx.func_type(f)?.clone();
                self.pop_vals(&ty.params)?;
                self.push_vals(&ty.results);
                self.emit(Op::Call(f));
            }
            0x11 | 0x13 => {
                let ty = self.r.u32()?;
                let table = self.r.u32()?;
                let t = self.ctx.table(table)?;
                if !types::ref_sub(self.types(), t.elem, RefType::null(HeapType::Func)) {
                    return Err(mismatch());
                }
                let ft = self.types().func(ty)?.clone();
                let at = self.table_addr(table)?;
                self.pop_expect(at)?;
                self.pop_vals(&ft.params)?;
                if op == 0x11 {
                    self.push_vals(&ft.results);
                    self.emit(Op::CallIndirect { ty, table });
                } else {
                    self.check_call_results(&ft.results)?;
                    self.emit(Op::ReturnCallIndirect { ty, table });
                    self.unreachable();
                }
            }
            0x12 => {
                let f = self.r.u32()?;
                let ty = self.ctx.func_type(f)?.clone();
                self.check_call_results(&ty.results)?;
                self.pop_vals(&ty.params)?;
                self.emit(Op::ReturnCall(f));
                self.unreachable();
            }
            0x14 | 0x15 => {
                let ty = self.r.u32()?;
                let ft = self.types().func(ty)?.clone();
                let fref = self.def_ref(ty, true)?;
                self.pop_expect(fref)?;
                self.pop_vals(&ft.params)?;
                if op == 0x14 {
                    self.push_vals(&ft.results);
                    self.emit(Op::CallRef);
                } else {
                    self.check_call_results(&ft.results)?;
                    self.emit(Op::ReturnCallRef);
                    self.unreachable();
                }
            }
            0x08 => {
                let tag = self.r.u32()?;
                let ty = self.ctx.tag_type(tag)?.clone();
                self.pop_vals(&ty.params)?;
                self.emit(Op::Throw(tag));
                self.unreachable();
            }
            0x0a => {
                self.pop_expect(ref_of(true, HeapType::Exn))?;
                self.emit(Op::ThrowRef);
                self.unreachable();
            }
            0x1f => self.try_table()?,
            0x1a => {
                self.pop()?;
                self.emit(Op::Drop);
            }
            0x1b => {
                self.pop_expect(I32)?;
                let a = self.pop()?;
                let b = self.pop()?;
                let numeric = |t: Option<ValType>| !matches!(t, Some(ValType::Ref(_)));
                if !numeric(a) || !numeric(b) {
                    return Err(mismatch());
                }
                if let (Some(a), Some(b)) = (a, b) {
                    if a != b {
                        return Err(mismatch());
                    }
                }
                self.push_opt(a.or(b));
                self.emit(Op::Select);
            }
            0x1c => {
                let n = self.r.u32()?;
                if n != 1 {
                    return Err(Error::invalid("invalid result arity"));
                }
                let t = self.val_type()?;
                self.pop_expect(I32)?;
                self.pop_expect(t)?;
                self.pop_expect(t)?;
                self.push(t);
                self.emit(Op::Select);
            }
            0x20 => {
                let i = self.r.u32()?;
                let t = *self
                    .locals
                    .get(i as usize)
                    .ok_or_else(|| Error::invalid("unknown local"))?;
                if !self.inits[i as usize] {
                    return Err(Error::invalid("uninitialized local"));
                }
                self.push(t);
                self.emit(Op::LocalGet(i));
            }
            0x21 | 0x22 => {
                let i = self.r.u32()?;
                let t = *self
                    .locals
                    .get(i as usize)
                    .ok_or_else(|| Error::invalid("unknown local"))?;
                self.pop_expect(t)?;
                if !self.inits[i as usize] {
                    self.inits[i as usize] = true;
                    self.set_locals.push(i);
                }
                if op == 0x21 {
                    self.emit(Op::LocalSet(i));
                } else {
                    self.push(t);
                    self.emit(Op::LocalTee(i));
                }
            }
            0x23 => {
                let g = self.r.u32()?;
                let global = *self
                    .ctx
                    .globals
                    .get(g as usize)
                    .ok_or_else(|| Error::invalid("unknown global"))?;
                if let Some(rules) = &self.constant {
                    if g as usize >= rules.globals {
                        return Err(Error::invalid("unknown global"));
                    }
                    if global.mutable {
                        return Err(Error::invalid("constant expression required"));
                    }
                }
                self.push(global.ty);
                self.emit(Op::GlobalGet(g));
            }
            0x24 => {
                let g = self.r.u32()?;
                let global = *self
                    .ctx
                    .globals
                    .get(g as usize)
                    .ok_or_else(|| Error::invalid("unknown global"))?;
                if !global.mutable {
                    return Err(Error::invalid("global is immutable"));
                }
                self.pop_expect(global.ty)?;
                self.emit(Op::GlobalSet(g));
            }
            0x25 => {
                let t = self.r.u32()?;
                let elem = self.ctx.table(t)?.elem;
                let at = self.table_addr(t)?;
                self.pop_expect(at)?;
                self.push(ValType::Ref(elem));
                self.emit(Op::TableGet(t));
            }
            0x26 => {
                let t = self.r.u32()?;
                let elem = self.ctx.table(t)?.elem;
                let at = self.table_addr(t)?;
                self.pop_expect(ValType::Ref(elem))?;
                self.pop_expect(at)?;
                self.emit(Op::TableSet(t));
            }
            0x28..=0x35 => {
                let (max_align, result) = match op {
                    0x28 => (2, I32),
                    0x29 => (3, I64),
                    0x2a => (2, F32),
                    0x2b => (3, F64),
                    0x2c | 0x2d => (0, I32),
                    0x2e | 0x2f => (1, I32),
                    0x30 | 0x31 => (0, I64),
                    0x32 | 0x33 => (1, I64),
                    _ => (2, I64),
                };
                let (mem, offset, at) = self.memarg(max_align)?;
                self.pop_expect(at)?;
                self.push(result);
                self.emit(Op::Load {
                    op: op.into(),
                    mem,
                    offset,
                });
            }
            0x36..=0x3e => {
                let (max_align, value) = match op {
                    0x36 => (2, I32),
                    0x37 => (3, I64),
                    0x38 => (2, F32),
                    0x39 => (3, F64),
                    0x3a => (0, I32),
                    0x3b => (1, I32),
                    0x3c => (0, I64),
                    0x3d => (1, I64),
                    _ => (2, I64),
                };
                let (mem, offset, at) = self.memarg(max_align)?;
                self.pop_expect(value)?;
                self.pop_expect(at)?;
                self.emit(Op::Store {
                    op: op.into(),
                    mem,
                    offset,
                });
            }
            0x3f => {
                let m = self.r.u32()?;
                let at = self.mem_addr(m)?;
                self.push(at);
                self.emit(Op::MemorySize(m));
            }
            0x40 => {
                let m = self.r.u32()?;
                let at = self.mem_addr(m)?;
                self.pop_expect(at)?;
                self.push(at);
                self.emit(Op::MemoryGrow(m));
            }
            0x41 => {
                let v = self.r.s32()?;
                self.push(I32);
                self.emit(Op::Const(ConstValue::I32(v)));
            }
            0x42 => {
                let v = self.r.s64()?;
                self.push(I64);
                self.emit(Op::Const(ConstValue::I64(v)));
            }
            0x43 => {
                let v = self.r.f32()?;
                self.push(F32);
                self.emit(Op::Const(ConstValue::F32(v)));
            }
            0x44 => {
                let v = self.r.f64()?;
                self.push(F64);
                self.emit(Op::Const(ConstValue::F64(v)));
            }
            0x45..=0xc4 => {
                if self.constant.is_some() && !matches!(op, 0x6a | 0x6b | 0x6c | 0x7c | 0x7d | 0x7e)
                {
                    return Err(Error::invalid("constant expression required"));
                }
                self.numeric(op.into())?;
            }
            0xd0 => {
                let heap = self.heap_type()?;
                self.push(ref_of(true, heap));
                self.emit(Op::RefNull);
            }
            0xd1 => {
                self.pop_ref()?;
                self.push(I32);
                self.emit(Op::RefIsNull);
            }
            0xd2 => {
                let f = self.r.u32()?;
                let ty = *self
                    .ctx
                    .funcs
                    .get(f as usize)
                    .ok_or_else(|| Error::invalid("unknown function"))?;
                if self.constant.is_none()
                    && !self.ctx.refs.get(f as usize).copied().unwrap_or(false)
                {
                    return Err(Error::invalid("undeclared function reference"));
                }
                let heap = self.types().heap(ty)?;
                self.push(ref_of(false, heap));
                self.emit(Op::RefFunc(f));
            }
            0xd3 => {
                self.pop_expect(ref_of(true, HeapType::Eq))?;
                self.pop_expect(ref_of(true, HeapType::Eq))?;
                self.push(I32);
                self.emit(Op::RefEq);
            }
            0xd4 => {
                let r = self.pop_ref()?;
                self.push_opt(r.map(|r| ref_of(false, r.heap)));
                self.emit(Op::RefAsNonNull);
            }
            0xd5 => {
                let depth = self.r.u32()?;
                let r = self.pop_ref()?;
                let at = self.ops.len();
                let target = self.target(depth, Fixup::Op(at))?;
                let types = self.label_types(depth)?;
                self.pop_vals(&types)?;
                self.push_vals(&types);
                self.push_opt(r.map(|r| ref_of(false, r.heap)));
                self.emit(Op::BrOnNull(target));
            }
            0xd6 => {
                let depth = self.r.u32()?;
                let types = self.label_types(depth)?;
                let Some((last, rest)) = types.split_last() else {
                    return Err(mismatch());
                };
                if !matches!(last, ValType::Ref(_)) {
                    return Err(mismatch());
                }
                let r = self.pop_ref()?;
                self.push_opt(r.map(|r| ref_of(false, r.heap)));
                self.pop_vals(&types)?;
                self.push_vals(rest);
                let at = self.ops.len();
                let target = self.target(depth, Fixup::Op(at))?;
                self.emit(Op::BrOnNonNull(target));
            }
            0xfb => self.gc()?,
            0xfc => self.misc()?,
            0xfd => self.simd()?,
            _ => return Err(Error::malformed(format!("illegal opcode 0x{op:02x}"))),
        }
        Ok(())
    }

    fn end(&mut self) -> Result<(), Error> {
        let top = self.ctrls.last().expect("a frame");
        if top.kind == Kind::If {
            // An `if` without `else` passes its parameters through the missing branch.
            let (params, results) = (top.params.clone(), top.results.clone());
            let frame = self.pop_ctrl()?;
            self.push_vals(&params);
            self.ctrls.push(Frame {
                kind: Kind::Else,
                params: params.clone(),
                results,
                height: frame.height,
                unreachable: false,
                init_height: self.set_locals.len(),
                start_pc: frame.start_pc,
                fixups: frame.fixups,
                marker: 0,
            });
            let pc = self.ops.len() as u32;
            self.patch(Fixup::Op(frame.marker), pc);
        }
        let frame = self.pop_ctrl()?;
        let pc = self.ops.len() as u32;
        for fixup in &frame.fixups {
            self.patch(*fixup, pc);
        }
        match frame.kind {
            Kind::TryTable => self.regions[frame.marker].end = pc,
            Kind::Function => self.emit(Op::Return),
            _ => {}
        }
        self.push_vals(&frame.results);
        if frame.kind == Kind::Function {
            self.vals.clear();
        }
        Ok(())
    }

    fn try_table(&mut self) -> Result<(), Error> {
        let (params, results) = self.block_type()?;
        let n = self.r.count(MAX_BR_TABLE, "catch clauses")?;
        let region = self.regions.len();
        self.regions.push(TryRegion {
            start: self.ops.len() as u32,
            end: 0,
            catches: Box::new([]),
        });
        let mut catches = Vec::with_capacity(n as usize);
        for c in 0..n as usize {
            let kind = self.r.byte()?;
            let (kind, payload) = match kind {
                0x00 | 0x01 => {
                    let tag = self.r.u32()?;
                    let mut payload = self.ctx.tag_type(tag)?.params.to_vec();
                    if kind == 0x01 {
                        payload.push(ref_of(false, HeapType::Exn));
                        (CatchKind::TagRef(tag), payload)
                    } else {
                        (CatchKind::Tag(tag), payload)
                    }
                }
                0x02 => (CatchKind::All, Vec::new()),
                0x03 => (CatchKind::AllRef, vec![ref_of(false, HeapType::Exn)]),
                _ => return Err(Error::malformed("malformed catch clause")),
            };
            let depth = self.r.u32()?;
            let label = self.label_types(depth)?;
            if label.len() != payload.len()
                || payload
                    .iter()
                    .zip(label.iter())
                    .any(|(a, b)| !self.sub(*a, *b))
            {
                return Err(mismatch());
            }
            let target = self.target(depth, Fixup::Catch(region, c))?;
            catches.push(Catch { kind, target });
        }
        self.regions[region].catches = catches.into();
        self.pop_vals(&params)?;
        self.push_ctrl(Kind::TryTable, params, results);
        self.ctrls.last_mut().expect("a frame").marker = region;
        Ok(())
    }

    fn numeric(&mut self, op: u16) -> Result<(), Error> {
        let (params, result) = num_sig(op).ok_or_else(|| Error::malformed("illegal opcode"))?;
        self.pop_vals(params)?;
        self.push(result);
        self.emit(Op::Num(op));
        Ok(())
    }

    fn cast_type(&mut self, nullable: bool) -> Result<Cast, Error> {
        let heap = self.heap_type()?;
        Ok(Cast { nullable, heap })
    }

    fn cast_operand(&mut self, to: Cast) -> Result<(), Error> {
        let top = types::top(self.types(), to.heap);
        self.pop_expect(ref_of(true, top))?;
        Ok(())
    }

    fn gc(&mut self) -> Result<(), Error> {
        let sub = self.r.u32()?;
        if self.constant.is_some() && !matches!(sub, 0 | 1 | 6 | 7 | 8 | 26 | 27 | 28) {
            return Err(Error::invalid("constant expression required"));
        }
        match sub {
            0 | 1 => {
                let ty = self.type_index()?;
                let fields = self.struct_fields(ty)?;
                if sub == 0 {
                    let ts: Vec<ValType> = fields.iter().map(|f| f.storage.unpacked()).collect();
                    self.pop_vals(&ts)?;
                    self.emit(Op::StructNew(ty));
                } else {
                    if fields
                        .iter()
                        .any(|f| !f.storage.unpacked().is_defaultable())
                    {
                        return Err(Error::invalid("type mismatch: field is not defaultable"));
                    }
                    self.emit(Op::StructNewDefault(ty));
                }
                let t = self.def_ref(ty, false)?;
                self.push(t);
            }
            2..=4 => {
                let ty = self.type_index()?;
                let field = self.r.u32()?;
                let fields = self.struct_fields(ty)?;
                let f = *fields
                    .get(field as usize)
                    .ok_or_else(|| Error::invalid("unknown field"))?;
                let ext = extend_for(sub - 2, f.storage)?;
                let t = self.def_ref(ty, true)?;
                self.pop_expect(t)?;
                self.push(f.storage.unpacked());
                self.emit(Op::StructGet { ty, field, ext });
            }
            5 => {
                let ty = self.type_index()?;
                let field = self.r.u32()?;
                let fields = self.struct_fields(ty)?;
                let f = *fields
                    .get(field as usize)
                    .ok_or_else(|| Error::invalid("unknown field"))?;
                if !f.mutable {
                    return Err(Error::invalid("field is immutable"));
                }
                self.pop_expect(f.storage.unpacked())?;
                let t = self.def_ref(ty, true)?;
                self.pop_expect(t)?;
                self.emit(Op::StructSet { ty, field });
            }
            6 | 7 => {
                let ty = self.type_index()?;
                let elem = self.array_elem(ty)?;
                self.pop_expect(I32)?;
                if sub == 6 {
                    self.pop_expect(elem.storage.unpacked())?;
                    self.emit(Op::ArrayNew(ty));
                } else {
                    if !elem.storage.unpacked().is_defaultable() {
                        return Err(Error::invalid("type mismatch: element is not defaultable"));
                    }
                    self.emit(Op::ArrayNewDefault(ty));
                }
                let t = self.def_ref(ty, false)?;
                self.push(t);
            }
            8 => {
                let ty = self.type_index()?;
                let len = self.r.u32()?;
                if len > MAX_ARRAY_NEW_FIXED {
                    return Err(Error::limit("array.new_fixed is too long"));
                }
                let elem = self.array_elem(ty)?;
                for _ in 0..len {
                    self.pop_expect(elem.storage.unpacked())?;
                }
                let t = self.def_ref(ty, false)?;
                self.push(t);
                self.emit(Op::ArrayNewFixed { ty, len });
            }
            9 | 18 => {
                let ty = self.type_index()?;
                let data = self.r.u32()?;
                let elem = self.array_elem(ty)?;
                if matches!(elem.storage.unpacked(), ValType::Ref(_)) {
                    return Err(Error::invalid("array type is not numeric or vector"));
                }
                self.ctx.data(data)?;
                self.pop_expect(I32)?;
                self.pop_expect(I32)?;
                if sub == 9 {
                    let t = self.def_ref(ty, false)?;
                    self.push(t);
                    self.emit(Op::ArrayNewData { ty, data });
                } else {
                    if !elem.mutable {
                        return Err(Error::invalid("array is immutable"));
                    }
                    self.pop_expect(I32)?;
                    let t = self.def_ref(ty, true)?;
                    self.pop_expect(t)?;
                    self.emit(Op::ArrayInitData(data));
                }
            }
            10 | 19 => {
                let ty = self.type_index()?;
                let e = self.r.u32()?;
                let elem = self.array_elem(ty)?;
                let seg = self.ctx.elem(e)?;
                if !self.sub(ValType::Ref(seg), elem.storage.unpacked()) || elem.storage.is_packed()
                {
                    return Err(mismatch());
                }
                self.pop_expect(I32)?;
                self.pop_expect(I32)?;
                if sub == 10 {
                    let t = self.def_ref(ty, false)?;
                    self.push(t);
                    self.emit(Op::ArrayNewElem { ty, elem: e });
                } else {
                    if !elem.mutable {
                        return Err(Error::invalid("array is immutable"));
                    }
                    self.pop_expect(I32)?;
                    let t = self.def_ref(ty, true)?;
                    self.pop_expect(t)?;
                    self.emit(Op::ArrayInitElem(e));
                }
            }
            11..=13 => {
                let ty = self.type_index()?;
                let elem = self.array_elem(ty)?;
                let ext = extend_for(sub - 11, elem.storage)?;
                self.pop_expect(I32)?;
                let t = self.def_ref(ty, true)?;
                self.pop_expect(t)?;
                self.push(elem.storage.unpacked());
                self.emit(Op::ArrayGet(ext));
            }
            14 => {
                let ty = self.type_index()?;
                let elem = self.array_elem(ty)?;
                if !elem.mutable {
                    return Err(Error::invalid("array is immutable"));
                }
                self.pop_expect(elem.storage.unpacked())?;
                self.pop_expect(I32)?;
                let t = self.def_ref(ty, true)?;
                self.pop_expect(t)?;
                self.emit(Op::ArraySet);
            }
            15 => {
                self.pop_expect(ref_of(true, HeapType::Array))?;
                self.push(I32);
                self.emit(Op::ArrayLen);
            }
            16 => {
                let ty = self.type_index()?;
                let elem = self.array_elem(ty)?;
                if !elem.mutable {
                    return Err(Error::invalid("array is immutable"));
                }
                self.pop_expect(I32)?;
                self.pop_expect(elem.storage.unpacked())?;
                self.pop_expect(I32)?;
                let t = self.def_ref(ty, true)?;
                self.pop_expect(t)?;
                self.emit(Op::ArrayFill);
            }
            17 => {
                let dst = self.type_index()?;
                let src = self.type_index()?;
                let de = self.array_elem(dst)?;
                let se = self.array_elem(src)?;
                if !de.mutable {
                    return Err(Error::invalid("array is immutable"));
                }
                let ok = match (se.storage, de.storage) {
                    (StorageType::Val(s), StorageType::Val(d)) => self.sub(s, d),
                    (s, d) => s == d,
                };
                if !ok {
                    return Err(mismatch());
                }
                self.pop_expect(I32)?;
                self.pop_expect(I32)?;
                let st = self.def_ref(src, true)?;
                self.pop_expect(st)?;
                self.pop_expect(I32)?;
                let dt = self.def_ref(dst, true)?;
                self.pop_expect(dt)?;
                self.emit(Op::ArrayCopy);
            }
            20..=23 => {
                let to = self.cast_type(sub == 21 || sub == 23)?;
                self.cast_operand(to)?;
                if sub <= 21 {
                    self.push(I32);
                    self.emit(Op::RefTest(to));
                } else {
                    self.push(ref_of(to.nullable, to.heap));
                    self.emit(Op::RefCast(to));
                }
            }
            24 | 25 => {
                let flags = self.r.byte()?;
                if flags > 3 {
                    return Err(Error::malformed("malformed cast flags"));
                }
                let depth = self.r.u32()?;
                let h1 = self.heap_type()?;
                let h2 = self.heap_type()?;
                let rt1 = RefType {
                    nullable: flags & 1 != 0,
                    heap: h1,
                };
                let rt2 = RefType {
                    nullable: flags & 2 != 0,
                    heap: h2,
                };
                if !types::ref_sub(self.types(), rt2, rt1) {
                    return Err(mismatch());
                }
                let diff = RefType {
                    nullable: rt1.nullable && !rt2.nullable,
                    heap: rt1.heap,
                };
                let (taken, fallthrough) = if sub == 24 { (rt2, diff) } else { (diff, rt2) };
                self.pop_expect(ValType::Ref(rt1))?;
                self.push(ValType::Ref(taken));
                let types = self.label_types(depth)?;
                if types.is_empty() {
                    return Err(mismatch());
                }
                self.pop_vals(&types)?;
                self.push_vals(&types[..types.len() - 1]);
                self.push(ValType::Ref(fallthrough));
                let at = self.ops.len();
                let target = self.target(depth, Fixup::Op(at))?;
                let cast = Cast {
                    nullable: rt2.nullable,
                    heap: rt2.heap,
                };
                self.emit(if sub == 24 {
                    Op::BrOnCast(target, cast)
                } else {
                    Op::BrOnCastFail(target, cast)
                });
            }
            26 | 27 => {
                let (from, to, op) = if sub == 26 {
                    (HeapType::Extern, HeapType::Any, Op::AnyConvertExtern)
                } else {
                    (HeapType::Any, HeapType::Extern, Op::ExternConvertAny)
                };
                let r = self.pop_expect(ref_of(true, from))?;
                let nullable = match r {
                    Some(ValType::Ref(r)) => r.nullable,
                    _ => false,
                };
                self.push(ref_of(nullable, to));
                self.emit(op);
            }
            28 => {
                self.pop_expect(I32)?;
                self.push(ref_of(false, HeapType::I31));
                self.emit(Op::RefI31);
            }
            29 | 30 => {
                self.pop_expect(ref_of(true, HeapType::I31))?;
                self.push(I32);
                self.emit(Op::I31Get(if sub == 29 {
                    Extend::Signed
                } else {
                    Extend::Unsigned
                }));
            }
            _ => return Err(Error::malformed("illegal opcode")),
        }
        Ok(())
    }

    fn misc(&mut self) -> Result<(), Error> {
        let sub = self.r.u32()?;
        match sub {
            0..=7 => self.numeric(0xfc00 + sub as u16)?,
            8 => {
                let data = self.r.u32()?;
                let mem = self.r.u32()?;
                let at = self.mem_addr(mem)?;
                self.ctx.data(data)?;
                self.pop_expect(I32)?;
                self.pop_expect(I32)?;
                self.pop_expect(at)?;
                self.emit(Op::MemoryInit { data, mem });
            }
            9 => {
                let data = self.r.u32()?;
                self.ctx.data(data)?;
                self.emit(Op::DataDrop(data));
            }
            10 => {
                let dst = self.r.u32()?;
                let src = self.r.u32()?;
                let (dt, st) = (self.mem_addr(dst)?, self.mem_addr(src)?);
                let n = if dt == I32 || st == I32 { I32 } else { I64 };
                self.pop_expect(n)?;
                self.pop_expect(st)?;
                self.pop_expect(dt)?;
                self.emit(Op::MemoryCopy { dst, src });
            }
            11 => {
                let mem = self.r.u32()?;
                let at = self.mem_addr(mem)?;
                self.pop_expect(at)?;
                self.pop_expect(I32)?;
                self.pop_expect(at)?;
                self.emit(Op::MemoryFill(mem));
            }
            12 => {
                let elem = self.r.u32()?;
                let table = self.r.u32()?;
                let seg = self.ctx.elem(elem)?;
                let t = *self.ctx.table(table)?;
                if !types::ref_sub(self.types(), seg, t.elem) {
                    return Err(mismatch());
                }
                self.pop_expect(I32)?;
                self.pop_expect(I32)?;
                self.pop_expect(if t.is64 { I64 } else { I32 })?;
                self.emit(Op::TableInit { elem, table });
            }
            13 => {
                let elem = self.r.u32()?;
                self.ctx.elem(elem)?;
                self.emit(Op::ElemDrop(elem));
            }
            14 => {
                let dst = self.r.u32()?;
                let src = self.r.u32()?;
                let d = *self.ctx.table(dst)?;
                let s = *self.ctx.table(src)?;
                if !types::ref_sub(self.types(), s.elem, d.elem) {
                    return Err(mismatch());
                }
                let n = if d.is64 && s.is64 { I64 } else { I32 };
                self.pop_expect(n)?;
                self.pop_expect(if s.is64 { I64 } else { I32 })?;
                self.pop_expect(if d.is64 { I64 } else { I32 })?;
                self.emit(Op::TableCopy { dst, src });
            }
            15 => {
                let t = self.r.u32()?;
                let table = *self.ctx.table(t)?;
                let at = self.table_addr(t)?;
                self.pop_expect(at)?;
                self.pop_expect(ValType::Ref(table.elem))?;
                self.push(at);
                self.emit(Op::TableGrow(t));
            }
            16 => {
                let t = self.r.u32()?;
                let at = self.table_addr(t)?;
                self.push(at);
                self.emit(Op::TableSize(t));
            }
            17 => {
                let t = self.r.u32()?;
                let table = *self.ctx.table(t)?;
                let at = self.table_addr(t)?;
                self.pop_expect(at)?;
                self.pop_expect(ValType::Ref(table.elem))?;
                self.pop_expect(at)?;
                self.emit(Op::TableFill(t));
            }
            _ => return Err(Error::malformed("illegal opcode")),
        }
        Ok(())
    }

    fn simd(&mut self) -> Result<(), Error> {
        let sub = self.r.u32()?;
        if self.constant.is_some() && sub != 0x0c {
            return Err(Error::invalid("constant expression required"));
        }
        let op = u16::try_from(sub).map_err(|_| Error::malformed("illegal opcode"))?;
        match op {
            0x00..=0x0b | 0x5c | 0x5d => {
                let max_align = match op {
                    0x00 | 0x0b => 4,
                    0x01..=0x06 | 0x0a | 0x5d => 3,
                    0x07 => 0,
                    0x08 => 1,
                    _ => 2,
                };
                let (mem, offset, at) = self.memarg(max_align)?;
                if op == 0x0b {
                    self.pop_expect(V128)?;
                    self.pop_expect(at)?;
                    self.emit(Op::Store {
                        op: 0xfd00 + op,
                        mem,
                        offset,
                    });
                } else {
                    self.pop_expect(at)?;
                    self.push(V128);
                    self.emit(Op::Load {
                        op: 0xfd00 + op,
                        mem,
                        offset,
                    });
                }
            }
            0x54..=0x5b => {
                let width = (op - 0x54) % 4;
                let (mem, offset, at) = self.memarg(u32::from(width))?;
                let lane = self.r.byte()?;
                if lane >= 16 >> width {
                    return Err(Error::invalid("invalid lane index"));
                }
                self.pop_expect(V128)?;
                self.pop_expect(at)?;
                if op <= 0x57 {
                    self.push(V128);
                    self.emit(Op::LoadLane {
                        op,
                        mem,
                        offset,
                        lane,
                    });
                } else {
                    self.emit(Op::StoreLane {
                        op,
                        mem,
                        offset,
                        lane,
                    });
                }
            }
            0x0c => {
                let v = self.r.v128()?;
                self.push(V128);
                self.emit(Op::Const(ConstValue::V128(v)));
            }
            0x0d => {
                let mut lanes = [0u8; 16];
                for lane in &mut lanes {
                    *lane = self.r.byte()?;
                    if *lane >= 32 {
                        return Err(Error::invalid("invalid lane index"));
                    }
                }
                self.pop_expect(V128)?;
                self.pop_expect(V128)?;
                self.push(V128);
                self.emit(Op::Shuffle(Box::new(lanes)));
            }
            0x15..=0x22 => {
                let lane = self.r.byte()?;
                let (lanes, scalar) = match op {
                    0x15..=0x17 => (16, I32),
                    0x18..=0x1a => (8, I32),
                    0x1b | 0x1c => (4, I32),
                    0x1d | 0x1e => (2, I64),
                    0x1f | 0x20 => (4, F32),
                    _ => (2, F64),
                };
                if lane >= lanes {
                    return Err(Error::invalid("invalid lane index"));
                }
                let replace = matches!(op, 0x17 | 0x1a | 0x1c | 0x1e | 0x20 | 0x22);
                if replace {
                    self.pop_expect(scalar)?;
                    self.pop_expect(V128)?;
                    self.push(V128);
                } else {
                    self.pop_expect(V128)?;
                    self.push(scalar);
                }
                self.emit(Op::SimdLane(op, lane));
            }
            _ => {
                let (params, result) =
                    simd_sig(op).ok_or_else(|| Error::malformed("illegal opcode"))?;
                self.pop_vals(params)?;
                self.push(result);
                self.emit(Op::Simd(op));
            }
        }
        Ok(())
    }
}

fn extend_for(variant: u32, storage: StorageType) -> Result<Extend, Error> {
    match (variant, storage.is_packed()) {
        (0, false) => Ok(Extend::None),
        (1, true) => Ok(Extend::Signed),
        (2, true) => Ok(Extend::Unsigned),
        _ => Err(Error::invalid(
            "type mismatch: packed field needs a signed or unsigned read",
        )),
    }
}

/// Operand and result types of the numeric instructions, by opcode.
fn num_sig(op: u16) -> Option<(&'static [ValType], ValType)> {
    const I: &[ValType] = &[I32];
    const II: &[ValType] = &[I32, I32];
    const L: &[ValType] = &[I64];
    const LL: &[ValType] = &[I64, I64];
    const F: &[ValType] = &[F32];
    const FF: &[ValType] = &[F32, F32];
    const D: &[ValType] = &[F64];
    const DD: &[ValType] = &[F64, F64];
    Some(match op {
        0x45 => (I, I32),
        0x46..=0x4f => (II, I32),
        0x50 => (L, I32),
        0x51..=0x5a => (LL, I32),
        0x5b..=0x60 => (FF, I32),
        0x61..=0x66 => (DD, I32),
        0x67..=0x69 => (I, I32),
        0x6a..=0x78 => (II, I32),
        0x79..=0x7b => (L, I64),
        0x7c..=0x8a => (LL, I64),
        0x8b..=0x91 => (F, F32),
        0x92..=0x98 => (FF, F32),
        0x99..=0x9f => (D, F64),
        0xa0..=0xa6 => (DD, F64),
        0xa7 => (L, I32),
        0xa8 | 0xa9 => (F, I32),
        0xaa | 0xab => (D, I32),
        0xac | 0xad => (I, I64),
        0xae | 0xaf => (F, I64),
        0xb0 | 0xb1 => (D, I64),
        0xb2 | 0xb3 => (I, F32),
        0xb4 | 0xb5 => (L, F32),
        0xb6 => (D, F32),
        0xb7 | 0xb8 => (I, F64),
        0xb9 | 0xba => (L, F64),
        0xbb => (F, F64),
        0xbc => (F, I32),
        0xbd => (D, I64),
        0xbe => (I, F32),
        0xbf => (L, F64),
        0xc0 | 0xc1 => (I, I32),
        0xc2..=0xc4 => (L, I64),
        0xfc00 | 0xfc01 => (F, I32),
        0xfc02 | 0xfc03 => (D, I32),
        0xfc04 | 0xfc05 => (F, I64),
        0xfc06 | 0xfc07 => (D, I64),
        _ => return None,
    })
}

/// Operand and result types of the SIMD instructions without immediates, by opcode.
fn simd_sig(op: u16) -> Option<(&'static [ValType], ValType)> {
    const V: &[ValType] = &[V128];
    const VV: &[ValType] = &[V128, V128];
    const VVV: &[ValType] = &[V128, V128, V128];
    const VI: &[ValType] = &[V128, I32];
    Some(match op {
        0x0e => (VV, V128),
        0x0f..=0x11 => (&[I32], V128),
        0x12 => (&[I64], V128),
        0x13 => (&[F32], V128),
        0x14 => (&[F64], V128),
        0x23..=0x4c => (VV, V128),
        0x4d => (V, V128),
        0x4e..=0x51 => (VV, V128),
        0x52 => (VVV, V128),
        0x53 => (V, I32),
        0x5e | 0x5f => (V, V128),
        0x60..=0x62 => (V, V128),
        0x63 | 0x64 => (V, I32),
        0x65 | 0x66 => (VV, V128),
        0x67..=0x6a => (V, V128),
        0x6b..=0x6d => (VI, V128),
        0x6e..=0x73 => (VV, V128),
        0x74 | 0x75 => (V, V128),
        0x76..=0x79 => (VV, V128),
        0x7a => (V, V128),
        0x7b => (VV, V128),
        0x7c..=0x7f => (V, V128),
        0x80 | 0x81 => (V, V128),
        0x82 => (VV, V128),
        0x83 | 0x84 => (V, I32),
        0x85 | 0x86 => (VV, V128),
        0x87..=0x8a => (V, V128),
        0x8b..=0x8d => (VI, V128),
        0x8e..=0x93 => (VV, V128),
        0x94 => (V, V128),
        0x95..=0x99 | 0x9b..=0x9f => (VV, V128),
        0xa0 | 0xa1 => (V, V128),
        0xa3 | 0xa4 => (V, I32),
        0xa7..=0xaa => (V, V128),
        0xab..=0xad => (VI, V128),
        0xae | 0xb1 | 0xb5..=0xba | 0xbc..=0xbf => (VV, V128),
        0xc0 | 0xc1 => (V, V128),
        0xc3 | 0xc4 => (V, I32),
        0xc7..=0xca => (V, V128),
        0xcb..=0xcd => (VI, V128),
        0xce | 0xd1 | 0xd5..=0xdf => (VV, V128),
        0xe0 | 0xe1 | 0xe3 => (V, V128),
        0xe4..=0xeb => (VV, V128),
        0xec | 0xed | 0xef => (V, V128),
        0xf0..=0xf7 => (VV, V128),
        0xf8..=0xff => (V, V128),
        0x100 => (VV, V128),
        0x101..=0x104 => (V, V128),
        0x105..=0x10c => (VVV, V128),
        0x10d..=0x112 => (VV, V128),
        0x113 => (VVV, V128),
        _ => return None,
    })
}
