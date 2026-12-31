use std::ops::Range;

use super::memory::span;
use super::{address, units_for, InstData, Linked, State};
use crate::wasmrt::module::TableType;
use crate::wasmrt::op::Op;
use crate::wasmrt::value::{Ref, Value};
use crate::wasmrt::Error;

#[derive(Clone)]
pub(super) struct TableInst {
    pub(super) ty: TableType,
    pub(super) elems: Vec<Ref>,
}

pub(super) fn oob_table() -> Error {
    Error::trap("out of bounds table access")
}

impl State {
    pub(super) fn new_table(&mut self, ty: TableType, init: Ref) -> Result<(), Error> {
        let tables = &mut self.settled_mut()?.tables;
        tables.push(TableInst {
            ty,
            elems: Vec::new(),
        });
        let t = tables.len() - 1;
        let grown = self.table_grow(t, ty.min, init)?;
        grown
            .map(|_| ())
            .ok_or_else(|| Error::limit("WASM table limit exceeded"))
    }

    fn table_grow(&mut self, t: usize, n: u64, init: Ref) -> Result<Option<u64>, Error> {
        let TableInst { ty, elems } = &self.settled.tables[t];
        let old = elems.len() as u64;
        let cap = if ty.is64 {
            u64::MAX
        } else {
            u64::from(u32::MAX)
        };
        let max = ty.max.unwrap_or(cap).min(cap);
        let Some(more) = old
            .checked_add(n)
            .filter(|new| *new <= max)
            .and_then(|_| usize::try_from(n).ok())
        else {
            return Ok(None);
        };
        self.settled_mut()?;
        let price = units_for::<Ref>(more);
        if price > self.fuel {
            return Ok(None);
        }
        let elems = &mut self.settled_mut()?.tables[t].elems;
        if elems.try_reserve(more).is_err() {
            return Ok(None);
        }
        elems.resize(elems.len() + more, init);
        self.fuel -= price;
        Ok(Some(old))
    }

    pub(super) fn table_get(&self, table: u32, i: u64) -> Option<Ref> {
        let elems = &self.settled.tables[table as usize].elems;
        elems.get(usize::try_from(i).ok()?).copied()
    }

    fn slots(&self, t: usize, start: u64, len: u64) -> Result<Range<usize>, Error> {
        let size = self.settled.tables[t].elems.len();
        let start = usize::try_from(start).map_err(|_| oob_table())?;
        let len = usize::try_from(len).map_err(|_| oob_table())?;
        span(start, len, size).ok_or_else(oob_table)
    }

    pub(super) fn elem_segment<'a>(
        &self,
        linked: &'a Linked,
        inst: &InstData,
        elem: u32,
    ) -> &'a [Ref] {
        let elem = inst.elems + elem as usize;
        if self.settled.dropped_elems[elem] {
            return &[];
        }
        &linked.elems[elem]
    }

    pub(super) fn table_init(
        &mut self,
        t: usize,
        refs: &[Ref],
        (d, s, n): (u64, usize, usize),
    ) -> Result<(), Error> {
        let from = span(s, n, refs.len()).ok_or_else(oob_table)?;
        let to = self.slots(t, d, n as u64)?;
        self.charge_for::<Ref>(n)?;
        self.settled_mut()?.tables[t].elems[to].copy_from_slice(&refs[from]);
        Ok(())
    }

    fn table_copy(
        &mut self,
        (dt, d): (usize, u64),
        (st, s): (usize, u64),
        n: u64,
    ) -> Result<(), Error> {
        let from = self.slots(st, s, n)?;
        let to = self.slots(dt, d, n)?;
        self.charge_for::<Ref>(from.len())?;
        let tables = &mut self.settled_mut()?.tables;
        if dt == st {
            tables[dt].elems.copy_within(from, to.start);
        } else {
            let [dst, src] = tables.get_disjoint_mut([dt, st]).expect("two tables");
            dst.elems[to].copy_from_slice(&src.elems[from]);
        }
        Ok(())
    }

    pub(super) fn table_op(
        &mut self,
        linked: &Linked,
        inst: &InstData,
        op: &Op,
    ) -> Result<(), Error> {
        let table = |index: u32| inst.tables[index as usize] as usize;
        match op {
            Op::TableGet(t) => {
                let i = self.pop_u64();
                let r = self.table_get(inst.tables[*t as usize], i);
                self.stack.push(Value::Ref(r.ok_or_else(oob_table)?));
            }
            Op::TableSet(t) => {
                let r = self.pop_ref();
                let i = self.pop_u64();
                let slot = self.slots(table(*t), i, 1)?.start;
                self.settled_mut()?.tables[table(*t)].elems[slot] = r;
            }
            Op::TableSize(t) => {
                let t = &self.settled.tables[table(*t)];
                let size = address(t.ty.is64, t.elems.len() as u64);
                self.stack.push(size);
            }
            Op::TableGrow(t) => {
                let n = self.pop_u64();
                let init = self.pop_ref();
                let is64 = self.settled.tables[table(*t)].ty.is64;
                let old = self.table_grow(table(*t), n, init)?.unwrap_or(u64::MAX);
                self.stack.push(address(is64, old));
            }
            Op::TableFill(t) => {
                let n = self.pop_u64();
                let r = self.pop_ref();
                let d = self.pop_u64();
                let range = self.slots(table(*t), d, n)?;
                self.charge_for::<Ref>(range.len())?;
                self.settled_mut()?.tables[table(*t)].elems[range].fill(r);
            }
            Op::TableCopy { dst, src } => {
                let n = self.pop_u64();
                let s = self.pop_u64();
                let d = self.pop_u64();
                self.table_copy((table(*dst), d), (table(*src), s), n)?;
            }
            Op::TableInit { elem, table: t } => {
                let n = self.pop_len();
                let s = self.pop_len();
                let d = self.pop_u64();
                let refs = self.elem_segment(linked, inst, *elem);
                self.table_init(table(*t), refs, (d, s, n))?;
            }
            Op::ElemDrop(e) => {
                self.settled_mut()?.dropped_elems[inst.elems + *e as usize] = true;
            }
            other => unreachable!("not a table op: {other:?}"),
        }
        Ok(())
    }
}
