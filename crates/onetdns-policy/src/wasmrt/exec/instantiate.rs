//! Instantiation: checking imports against the module's types, allocating its memories,
//! tables, globals and tags, and running its segments and start function.

use std::sync::Arc;

use super::{
    const_value, Extern, FuncInst, FuncKind, GlobalInst, InstData, MemInst, Store, TableInst,
};
use crate::wasmrt::module::{
    ElemItems, ExportKind, ImportKind, MemType, Mode, Module, TableType, PAGE,
};
use crate::wasmrt::op::{Code, Op};
use crate::wasmrt::types;
use crate::wasmrt::value::{Ref, Value};
use crate::wasmrt::{num, Error};

impl Store {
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
        let inst = Arc::new(self.link(module, imports)?);
        self.allocate(&inst)?;
        self.instances.push(inst.clone());
        let id = (self.instances.len() - 1) as u32;
        self.run_segments(&inst)?;
        if let Some(start) = module.start {
            self.invoke(inst.funcs[start as usize], &[])?;
        }
        Ok(id)
    }

    /// Maps each index space of the module to store addresses: the imports first, then the
    /// definitions `allocate` adds.
    fn link(&self, module: &Arc<Module>, imports: &[Extern]) -> Result<InstData, Error> {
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
        Ok(InstData {
            module: module.clone(),
            funcs: funcs.into(),
            tables: tables.into(),
            mems: mems.into(),
            globals: globals.into(),
            tags: tags.into(),
            elems,
            datas,
            exports,
        })
    }

    /// Adds the module's own functions, globals, tables, memories, tags and segments to the store.
    fn allocate(&mut self, inst: &Arc<InstData>) -> Result<(), Error> {
        let module = &inst.module;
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
            let value = self.eval_const(inst, init)?;
            let ty = module.globals[imported.globals as usize + i];
            self.globals.push(GlobalInst { ty, value });
        }
        for (i, init) in module.table_inits.iter().enumerate() {
            let value = match init {
                Some(code) => self.eval_const(inst, code)?.reference(),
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
                    .map(|e| Ok(self.eval_const(inst, e)?.reference()))
                    .collect::<Result<_, Error>>()?,
            };
            self.elems.push(refs);
        }
        for data in &module.datas {
            self.datas.push(data.bytes.clone());
        }
        Ok(())
    }

    /// Writes the active segments into their tables and memories, then drops the segments no
    /// instruction can use again.
    fn run_segments(&mut self, inst: &Arc<InstData>) -> Result<(), Error> {
        let module = &inst.module;
        for (i, elem) in module.elems.iter().enumerate() {
            match &elem.mode {
                Mode::Active { index, offset } => {
                    let d = self.eval_const(inst, offset)?.address();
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
                let d = self.eval_const(inst, offset)?.address();
                let n = data.bytes.len() as u64;
                self.memory_init(inst.mems[*index as usize], inst.datas[i], d, 0, n)?;
                self.datas[inst.datas[i] as usize] = Arc::from([]);
            }
        }
        Ok(())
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
}
