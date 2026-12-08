//! Calls, returns, branches, and unwinding to an exception handler.

use std::sync::Arc;

use super::{Flow, Frame, FuncKind, HostFunc, InstData, Store};
use crate::wasmrt::op::{CatchKind, Target};
use crate::wasmrt::types;
use crate::wasmrt::value::{Ref, Value};
use crate::wasmrt::Error;

impl Store {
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
    pub(super) fn call(&mut self, func: u32, f: &mut Frame) -> Result<Flow, Error> {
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

    pub(super) fn tail_call(
        &mut self,
        func: u32,
        f: &mut Frame,
        entry: usize,
    ) -> Result<Flow, Error> {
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

    pub(super) fn ret(&mut self, f: &mut Frame, entry: usize) -> Flow {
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
    pub(super) fn throw(&mut self, exn: u32, f: &mut Frame, entry: usize) -> Result<(), Error> {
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

    pub(super) fn branch(&mut self, base: usize, t: &Target) -> usize {
        let keep = t.keep as usize;
        let dst = base + t.height as usize;
        let len = self.stack.len();
        if dst + keep != len {
            self.stack.copy_within(len - keep..len, dst);
            self.stack.truncate(dst + keep);
        }
        t.pc as usize
    }
}
