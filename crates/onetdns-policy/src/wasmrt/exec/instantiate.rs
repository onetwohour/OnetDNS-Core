use std::sync::Arc;

use super::{Extern, FuncInst, FuncKind, InstData, Linked, State, Store};
use crate::wasmrt::module::{ElemItems, ExportKind, ImportKind, Mode, Module};
use crate::wasmrt::op::{Code, Op};
use crate::wasmrt::types;
use crate::wasmrt::value::{Ref, Value};
use crate::wasmrt::{num, Error};

impl Store {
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
                let func = &self.linked.funcs[a as usize];
                func.ty.is_sub_of(module.types.info(*t)?)
            }
            (ImportKind::Table(want), Extern::Table(a)) => {
                let t = &self.state.settled.tables[a as usize];
                t.ty.elem == want.elem
                    && t.ty.is64 == want.is64
                    && limits_match(t.elems.len() as u64, t.ty.max, want.min, want.max)
            }
            (ImportKind::Memory(want), Extern::Memory(a)) => {
                let m = &self.state.mems[a as usize];
                m.ty.is64 == want.is64 && limits_match(m.units(), m.ty.max, want.min, want.max)
            }
            (ImportKind::Global(want), Extern::Global(a)) => {
                let g = self.linked.globals[a as usize];
                g.mutable == want.mutable
                    && if g.mutable {
                        g.ty == want.ty
                    } else {
                        types::val_sub(&types::Registered, g.ty, want.ty)
                    }
            }
            (ImportKind::Tag(t), Extern::Tag(a)) => {
                self.linked.tags[a as usize].id == module.types.info(*t)?.id
            }
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(Error::link("incompatible import type"))
        }
    }

    /// As specified, a trap leaves the writes before it in place.
    pub fn instantiate(&mut self, module: &Arc<Module>, imports: &[Extern]) -> Result<u32, Error> {
        let inst = self.link(module, imports)?;
        let id = self.linked.instances.len();
        self.allocate(id as u32, &inst)?;
        self.linked.instances.push(inst);
        let inst = &self.linked.instances[id];
        self.state.run_segments(&self.linked, inst)?;
        if let Some(start) = module.start {
            self.state
                .invoke(&self.linked, inst.funcs[start as usize], &[])?;
        }
        Ok(id as u32)
    }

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
        let (linked, state) = (&self.linked, &self.state);
        let next = |n: usize, count: usize| (n as u32..(n + count) as u32);
        funcs.extend(next(linked.funcs.len(), module.code.len()));
        tables.extend(next(state.settled.tables.len(), module.table_inits.len()));
        mems.extend(next(state.mems.len(), module.mems.len() - mems.len()));
        globals.extend(next(linked.globals.len(), module.global_inits.len()));
        tags.extend(next(linked.tags.len(), module.tags.len() - tags.len()));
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
            elems: linked.elems.len(),
            datas: state.settled.dropped_datas.len(),
            exports,
        })
    }

    fn allocate(&mut self, id: u32, inst: &InstData) -> Result<(), Error> {
        let Store { linked, state } = self;
        let module = &inst.module;
        let imported = module.imported;
        for (index, ty) in module.funcs[imported.funcs as usize..].iter().enumerate() {
            linked.funcs.push(FuncInst {
                ty: module.types.info(*ty)?,
                kind: FuncKind::Wasm {
                    inst: id,
                    index: index as u32,
                },
            });
        }
        for (i, init) in module.global_inits.iter().enumerate() {
            let value = state.eval_const(linked, inst, init)?;
            state.globals.push(value);
            linked
                .globals
                .push(module.globals[imported.globals as usize + i]);
        }
        for (i, init) in module.table_inits.iter().enumerate() {
            let value = match init {
                Some(code) => state.eval_const(linked, inst, code)?.reference(),
                None => Ref::Null,
            };
            state.new_table(module.tables[imported.tables as usize + i], value)?;
        }
        for ty in &module.mems[imported.mems as usize..] {
            state.new_memory(*ty)?;
        }
        for t in &module.tags[imported.tags as usize..] {
            linked.tags.push(module.types.info(*t)?);
        }
        for elem in &module.elems {
            let refs = match &elem.items {
                ElemItems::Funcs(fs) => fs
                    .iter()
                    .map(|f| Ref::Func(inst.funcs[*f as usize]))
                    .collect(),
                ElemItems::Exprs(es) => es
                    .iter()
                    .map(|e| Ok(state.eval_const(linked, inst, e)?.reference()))
                    .collect::<Result<_, Error>>()?,
            };
            linked.elems.push(refs);
        }
        let settled = state.settled_mut()?;
        settled.dropped_elems.resize(linked.elems.len(), false);
        let datas = settled.dropped_datas.len() + module.datas.len();
        settled.dropped_datas.resize(datas, false);
        Ok(())
    }
}

impl State {
    fn run_segments(&mut self, linked: &Linked, inst: &InstData) -> Result<(), Error> {
        let module = &inst.module;
        for (i, elem) in module.elems.iter().enumerate() {
            if let Mode::Active { index, offset } = &elem.mode {
                let d = self.eval_const(linked, inst, offset)?.address();
                let refs = &linked.elems[inst.elems + i];
                let table = inst.tables[*index as usize] as usize;
                self.table_init(table, refs, (d, 0, refs.len()))?;
            }
            self.settled_mut()?.dropped_elems[inst.elems + i] = !matches!(elem.mode, Mode::Passive);
        }
        for (i, data) in module.datas.iter().enumerate() {
            if let Mode::Active { index, offset } = &data.mode {
                let d = self.eval_const(linked, inst, offset)?.address();
                let mem = inst.mems[*index as usize] as usize;
                self.memory_init(linked, mem, &data.bytes, (d, 0, data.bytes.len()))?;
                self.settled_mut()?.dropped_datas[inst.datas + i] = true;
            }
        }
        Ok(())
    }

    fn eval_const(
        &mut self,
        linked: &Linked,
        inst: &InstData,
        code: &Code,
    ) -> Result<Value, Error> {
        for op in code.ops.iter() {
            match op {
                Op::I32(v) => self.stack.push(Value::I32(*v)),
                Op::I64(v) => self.stack.push(Value::I64(*v)),
                Op::F32(v) => self.stack.push(Value::F32(*v)),
                Op::F64(v) => self.stack.push(Value::F64(*v)),
                Op::V128(v) => self.stack.push(Value::V128(**v)),
                Op::GlobalGet(g) => {
                    let v = self.globals[inst.globals[*g as usize] as usize];
                    self.stack.push(v);
                }
                Op::RefNull => self.stack.push(Value::Ref(Ref::Null)),
                Op::RefFunc(f) => self
                    .stack
                    .push(Value::Ref(Ref::Func(inst.funcs[*f as usize]))),
                Op::Num(n) => num::exec(*n, &mut self.stack)?,
                Op::Return => break,
                other => self.gc_op(linked, inst, other)?,
            }
        }
        Ok(self.pop())
    }
}
