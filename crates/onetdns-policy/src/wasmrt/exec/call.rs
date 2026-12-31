use super::gc::{find, ExnObj};
use super::{Flow, Frame, FuncKind, InstData, Linked, State};
use crate::wasmrt::op::{Catch, CatchKind, Code, Op, Target, TryRegion};
use crate::wasmrt::value::{Ref, Value};
use crate::wasmrt::Error;

impl Linked {
    pub(super) fn body(&self, func: u32) -> (&InstData, &Code) {
        match &self.funcs[func as usize].kind {
            FuncKind::Wasm { inst, index } => {
                let inst = &self.instances[*inst as usize];
                (inst, &inst.module.code[*index as usize])
            }
            FuncKind::Host(_) => unreachable!("a host function has no frame"),
        }
    }
}

impl State {
    pub(super) fn invoke(
        &mut self,
        linked: &Linked,
        func: u32,
        args: &[Value],
    ) -> Result<&[Value], Error> {
        let ty = linked.funcs[func as usize]
            .ty
            .func()
            .expect("function type");
        if args.len() != ty.params.len() {
            return Err(Error::trap("wrong number of arguments"));
        }
        self.stack.clear();
        self.frames.clear();
        self.stack.extend_from_slice(args);
        match &linked.funcs[func as usize].kind {
            FuncKind::Host(_) => self.call_host(linked, func)?,
            FuncKind::Wasm { .. } => {
                let frame = self.frame(linked, func)?;
                self.run(linked, frame)?;
            }
        }
        Ok(&self.stack)
    }

    fn call_host(&mut self, linked: &Linked, func: u32) -> Result<(), Error> {
        let callee = &linked.funcs[func as usize];
        let FuncKind::Host(host) = &callee.kind else {
            unreachable!("not a host function");
        };
        let params = callee.ty.func().expect("function type").params.len();
        let at = self.stack.len() - params;
        let results = host(&self.stack[at..])?;
        self.stack.truncate(at);
        self.stack.extend_from_slice(&results);
        Ok(())
    }

    fn frame(&mut self, linked: &Linked, func: u32) -> Result<Frame, Error> {
        let ty = linked.funcs[func as usize]
            .ty
            .func()
            .expect("function type");
        let (_, code) = linked.body(func);
        let base = self.stack.len() - ty.params.len();
        for (count, ty) in code.locals.iter() {
            let count = *count as usize;
            self.charge_for::<Value>(count)?;
            let end = self.stack.len() + count;
            self.stack.resize(end, Value::default_for(*ty));
        }
        Ok(Frame {
            func,
            pc: 0,
            results: ty.results.len() as u32,
            base,
        })
    }

    pub(super) fn call(
        &mut self,
        linked: &Linked,
        inst: &InstData,
        op: &Op,
        f: &mut Frame,
    ) -> Result<Flow, Error> {
        let func = match op {
            Op::Call(i) | Op::ReturnCall(i) => inst.funcs[*i as usize],
            Op::CallIndirect { ty, table } | Op::ReturnCallIndirect { ty, table } => {
                let i = self.pop_u64();
                let func = match self.table_get(inst.tables[*table as usize], i) {
                    None => return Err(Error::trap("undefined element")),
                    Some(Ref::Null) => return Err(Error::trap("uninitialized element")),
                    Some(Ref::Func(func)) => func,
                    Some(other) => unreachable!("validated funcref table holds {other:?}"),
                };
                let want = inst.module.types.info(*ty)?;
                if !linked.funcs[func as usize].ty.is_sub_of(want) {
                    return Err(Error::trap("indirect call type mismatch"));
                }
                func
            }
            _ => match self.pop_ref() {
                Ref::Func(func) => func,
                Ref::Null => return Err(Error::trap("null function reference")),
                other => unreachable!("validated function reference {other:?}"),
            },
        };
        let tail = matches!(
            op,
            Op::ReturnCall(_) | Op::ReturnCallIndirect { .. } | Op::ReturnCallRef
        );
        let callee = &linked.funcs[func as usize];
        if tail {
            let params = callee.ty.func().expect("function type").params.len();
            self.keep_top(params, f.base)?;
        }
        if matches!(callee.kind, FuncKind::Host(_)) {
            self.call_host(linked, func)?;
            return if tail { self.ret(f) } else { Ok(Flow::Next) };
        }
        let frame = self.frame(linked, func)?;
        let caller = std::mem::replace(f, frame);
        if !tail {
            self.frames.push(caller);
        }
        Ok(Flow::Switch)
    }

    fn keep_top(&mut self, keep: usize, to: usize) -> Result<(), Error> {
        let len = self.stack.len();
        if to + keep != len {
            self.charge_for::<Value>(keep)?;
            self.stack.copy_within(len - keep..len, to);
            self.stack.truncate(to + keep);
        }
        Ok(())
    }

    pub(super) fn ret(&mut self, f: &mut Frame) -> Result<Flow, Error> {
        self.keep_top(f.results as usize, f.base)?;
        Ok(match self.frames.pop() {
            Some(caller) => {
                *f = caller;
                Flow::Switch
            }
            None => Flow::Done,
        })
    }

    pub(super) fn branch(&mut self, base: usize, t: &Target) -> Result<usize, Error> {
        self.keep_top(t.keep as usize, base + t.height as usize)?;
        Ok(t.pc as usize)
    }

    pub(super) fn throw(&mut self, linked: &Linked, exn: u32, f: &mut Frame) -> Result<(), Error> {
        let (thrown, i) = find(&self.settled, &self.heap, exn, |o| o.exns.len());
        let ExnObj { tag, at, len } = thrown.exns[i];
        loop {
            let pc = f.pc - 1;
            let (inst, code) = linked.body(f.func);
            self.charge_for::<TryRegion>(code.regions.len())?;
            for region in code.regions.iter().rev() {
                if region.start > pc || pc >= region.end {
                    continue;
                }
                self.charge_for::<Catch>(region.catches.len())?;
                for c in region.catches.iter() {
                    let (hit, values, with_ref) = match c.kind {
                        CatchKind::Tag(t) => (inst.tags[t as usize] == tag, true, false),
                        CatchKind::TagRef(t) => (inst.tags[t as usize] == tag, true, true),
                        CatchKind::All => (true, false, false),
                        CatchKind::AllRef => (true, false, true),
                    };
                    if !hit {
                        continue;
                    }
                    self.stack.truncate(f.base + c.target.height as usize);
                    if values {
                        self.charge_for::<Value>(len)?;
                        let (thrown, _) = find(&self.settled, &self.heap, exn, |o| o.exns.len());
                        self.stack.extend_from_slice(&thrown.values[at..at + len]);
                    }
                    if with_ref {
                        self.stack.push(Value::Ref(Ref::Exn(exn)));
                    }
                    f.pc = c.target.pc;
                    return Ok(());
                }
            }
            self.stack.truncate(f.base);
            *f = self.frames.pop().ok_or_else(Error::exception)?;
        }
    }
}
