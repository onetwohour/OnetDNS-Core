use std::ops::Range;

use super::{address, InstData, Linked, State};
use crate::wasmrt::module::{self, MemType};
use crate::wasmrt::op::Op;
use crate::wasmrt::value::Value;
use crate::wasmrt::{simd, Error};

const PAGE: usize = 4096;
const PAGES_PER_UNIT: u64 = module::PAGE / PAGE as u64;

pub(super) type Page = [u8; PAGE];
pub(super) const ZERO: Page = [0; PAGE];

#[derive(Clone)]
pub(super) struct MemInst {
    pub(super) ty: MemType,
    pub(super) map: Vec<u32>,
}

#[derive(Clone, Copy)]
pub(super) struct Shared {
    mem: u32,
    page: u32,
    number: u32,
}

pub(super) fn oob_memory() -> Error {
    Error::trap("out of bounds memory access")
}

pub(super) fn span(start: usize, len: usize, size: usize) -> Option<Range<usize>> {
    let end = start.checked_add(len)?;
    (end <= size).then_some(start..end)
}

fn locate(addr: u64) -> (usize, usize) {
    let page = usize::try_from(addr / PAGE as u64).unwrap_or(usize::MAX);
    (page, (addr % PAGE as u64) as usize)
}

fn pieces(addr: u64, len: usize) -> impl Iterator<Item = (usize, usize, Range<usize>)> {
    let mut done = 0;
    std::iter::from_fn(move || {
        (done < len).then(|| {
            let (page, at) = locate(addr + done as u64);
            let start = done;
            done += (PAGE - at).min(len - done);
            (page, at, start..done)
        })
    })
}

impl MemInst {
    fn size(&self) -> u64 {
        self.map.len() as u64 * PAGE as u64
    }

    pub(super) fn units(&self) -> u64 {
        self.map.len() as u64 / PAGES_PER_UNIT
    }

    fn check(&self, addr: u64, len: usize) -> Result<(), Error> {
        let end = addr.checked_add(len as u64).ok_or_else(oob_memory)?;
        (end <= self.size()).then_some(()).ok_or_else(oob_memory)
    }
}

impl State {
    pub(super) fn new_memory(&mut self, ty: MemType) -> Result<(), Error> {
        self.mems.push(MemInst {
            ty,
            map: Vec::new(),
        });
        let grown = self.memory_grow(self.mems.len() - 1, ty.min);
        grown
            .map(|_| ())
            .ok_or_else(|| Error::limit("WASM memory limit exceeded"))
    }

    fn memory_grow(&mut self, m: usize, units: u64) -> Option<u64> {
        let mem = &self.mems[m];
        let old = mem.units();
        let cap = if mem.ty.is64 { 1 << 48 } else { 1 << 16 };
        let new = old.checked_add(units)?;
        if new > mem.ty.max.unwrap_or(cap).min(cap) {
            return None;
        }
        let more = usize::try_from(units.checked_mul(PAGES_PER_UNIT)?).ok()?;
        let price = super::units_for::<u32>(more);
        if price > self.fuel {
            return None;
        }
        let map = &mut self.mems[m].map;
        map.try_reserve(more).ok()?;
        map.resize(map.len() + more, 0);
        self.fuel -= price;
        Some(old)
    }

    fn page<'a>(&'a self, linked: &'a Linked, number: u32) -> &'a Page {
        let number = number as usize;
        match number.checked_sub(linked.pages.len()) {
            None => &linked.pages[number],
            Some(own) => &self.pages[own],
        }
    }

    fn own(&mut self, linked: &Linked, m: usize, page: usize) -> Result<usize, Error> {
        let number = *self.mems[m].map.get(page).ok_or_else(oob_memory)?;
        match (number as usize).checked_sub(linked.pages.len()) {
            Some(own) => Ok(own),
            None => self.take(linked, m, page, number),
        }
    }

    #[cold]
    fn take(
        &mut self,
        linked: &Linked,
        m: usize,
        page: usize,
        number: u32,
    ) -> Result<usize, Error> {
        self.charge_for::<Page>(1)?;
        let own = self.pages.len();
        let new = u32::try_from(linked.pages.len() + own)
            .map_err(|_| Error::limit("WASM memory limit exceeded"))?;
        let from = std::slice::from_ref(&linked.pages[number as usize]);
        self.pages.extend_from_slice(from);
        self.taken.push(Shared {
            mem: m as u32,
            page: page as u32,
            number,
        });
        self.mems[m].map[page] = new;
        Ok(own)
    }

    pub(super) fn give_back_pages(&mut self, image: &State) {
        for (mem, from) in self.mems.iter_mut().zip(&image.mems) {
            mem.map.truncate(from.map.len());
        }
        for Shared { mem, page, number } in self.taken.drain(..) {
            if let Some(slot) = self.mems[mem as usize].map.get_mut(page as usize) {
                *slot = number;
            }
        }
        self.pages.clear();
    }

    pub(super) fn read<const N: usize>(
        &self,
        linked: &Linked,
        m: usize,
        addr: u64,
    ) -> Result<[u8; N], Error> {
        let (page, at) = locate(addr);
        let number = *self.mems[m].map.get(page).ok_or_else(oob_memory)?;
        if let Some(bytes) = self.page(linked, number)[at..].first_chunk() {
            return Ok(*bytes);
        }
        let mut out = [0; N];
        self.read_into(linked, m, addr, &mut out)?;
        Ok(out)
    }

    fn read_into(&self, linked: &Linked, m: usize, addr: u64, out: &mut [u8]) -> Result<(), Error> {
        let mem = &self.mems[m];
        mem.check(addr, out.len())?;
        for (page, at, part) in pieces(addr, out.len()) {
            let from = &self.page(linked, mem.map[page])[at..at + part.len()];
            out[part].copy_from_slice(from);
        }
        Ok(())
    }

    fn write<const N: usize>(
        &mut self,
        linked: &Linked,
        m: usize,
        addr: u64,
        bytes: [u8; N],
    ) -> Result<(), Error> {
        let (page, at) = locate(addr);
        if at + N > PAGE {
            return self.write_from(linked, m, addr, &bytes);
        }
        let own = self.own(linked, m, page)?;
        self.pages[own][at..at + N].copy_from_slice(&bytes);
        Ok(())
    }

    pub(super) fn write_from(
        &mut self,
        linked: &Linked,
        m: usize,
        addr: u64,
        bytes: &[u8],
    ) -> Result<(), Error> {
        self.mems[m].check(addr, bytes.len())?;
        for (page, at, part) in pieces(addr, bytes.len()) {
            let own = self.own(linked, m, page)?;
            self.pages[own][at..at + part.len()].copy_from_slice(&bytes[part]);
        }
        Ok(())
    }

    pub(super) fn memory_init(
        &mut self,
        linked: &Linked,
        m: usize,
        data: &[u8],
        (d, s, n): (u64, usize, usize),
    ) -> Result<(), Error> {
        let part = span(s, n, data.len()).ok_or_else(oob_memory)?;
        self.mems[m].check(d, n)?;
        self.charge_for::<u8>(n)?;
        self.write_from(linked, m, d, &data[part])
    }

    fn memory_fill(
        &mut self,
        linked: &Linked,
        m: usize,
        (d, v, n): (u64, u8, u64),
    ) -> Result<(), Error> {
        let n = usize::try_from(n).map_err(|_| oob_memory())?;
        self.mems[m].check(d, n)?;
        self.charge_for::<u8>(n)?;
        for (page, at, part) in pieces(d, n) {
            let own = self.own(linked, m, page)?;
            self.pages[own][at..at + part.len()].fill(v);
        }
        Ok(())
    }

    fn memory_copy(
        &mut self,
        linked: &Linked,
        (dm, d): (usize, u64),
        (sm, s): (usize, u64),
        n: u64,
    ) -> Result<(), Error> {
        let n = usize::try_from(n).map_err(|_| oob_memory())?;
        self.mems[sm].check(s, n)?;
        self.mems[dm].check(d, n)?;
        self.charge_for::<u8>(n)?;
        let up = dm == sm && d > s;
        let mut left = n;
        while left > 0 {
            let done = n - left;
            let room = |start: u64| {
                if up {
                    locate(start + left as u64 - 1).1 + 1
                } else {
                    PAGE - locate(start + done as u64).1
                }
            };
            let piece = left.min(room(d)).min(room(s));
            let at = if up { left - piece } else { done } as u64;
            self.copy_piece(linked, (dm, d + at), (sm, s + at), piece)?;
            left -= piece;
        }
        Ok(())
    }

    fn copy_piece(
        &mut self,
        linked: &Linked,
        (dm, d): (usize, u64),
        (sm, s): (usize, u64),
        n: usize,
    ) -> Result<(), Error> {
        let ((to_page, to), (from_page, from)) = (locate(d), locate(s));
        let own = self.own(linked, dm, to_page)?;
        let number = self.mems[sm].map[from_page] as usize;
        match number.checked_sub(linked.pages.len()) {
            None => {
                let from = &linked.pages[number][from..from + n];
                self.pages[own][to..to + n].copy_from_slice(from);
            }
            Some(same) if same == own => self.pages[own].copy_within(from..from + n, to),
            Some(other) => {
                let pages = self.pages.get_disjoint_mut([own, other]);
                let [dst, src] = pages.expect("two pages of this state");
                dst[to..to + n].copy_from_slice(&src[from..from + n]);
            }
        }
        Ok(())
    }

    pub(super) fn memory_op(
        &mut self,
        linked: &Linked,
        inst: &InstData,
        op: &Op,
    ) -> Result<(), Error> {
        let mem = |index: u32| inst.mems[index as usize] as usize;
        match op {
            Op::MemorySize(m) => {
                let m = &self.mems[mem(*m)];
                self.stack.push(address(m.ty.is64, m.units()));
            }
            Op::MemoryGrow(m) => {
                let n = self.pop_u64();
                let is64 = self.mems[mem(*m)].ty.is64;
                let old = self.memory_grow(mem(*m), n).unwrap_or(u64::MAX);
                self.stack.push(address(is64, old));
            }
            Op::MemoryInit { data, mem: m } => {
                let n = self.pop_len();
                let s = self.pop_len();
                let d = self.pop_u64();
                let bytes = self.segment(inst, *data);
                self.memory_init(linked, mem(*m), bytes, (d, s, n))?;
            }
            Op::DataDrop(d) => {
                self.settled_mut()?.dropped_datas[inst.datas + *d as usize] = true;
            }
            Op::MemoryCopy { dst, src } => {
                let n = self.pop_u64();
                let s = self.pop_u64();
                let d = self.pop_u64();
                self.memory_copy(linked, (mem(*dst), d), (mem(*src), s), n)?;
            }
            Op::MemoryFill(m) => {
                let n = self.pop_u64();
                let v = self.pop().i32() as u8;
                let d = self.pop_u64();
                self.memory_fill(linked, mem(*m), (d, v, n))?;
            }
            other => unreachable!("not a memory op: {other:?}"),
        }
        Ok(())
    }

    pub(super) fn segment<'a>(&self, inst: &'a InstData, data: u32) -> &'a [u8] {
        if self.settled.dropped_datas[inst.datas + data as usize] {
            return &[];
        }
        &inst.module.datas[data as usize].bytes
    }

    pub(super) fn load(
        &mut self,
        linked: &Linked,
        op: u16,
        m: usize,
        offset: u64,
    ) -> Result<(), Error> {
        let at = self.pop_u64().checked_add(offset).ok_or_else(oob_memory)?;
        macro_rules! read {
            ($kind:ty) => {
                <$kind>::from_le_bytes(self.read(linked, m, at)?)
            };
        }
        let v = match op {
            0x28 => Value::I32(read!(i32)),
            0x29 => Value::I64(read!(i64)),
            0x2a => Value::F32(read!(u32)),
            0x2b => Value::F64(read!(u64)),
            0x2c => Value::I32(read!(i8).into()),
            0x2d => Value::I32(read!(u8).into()),
            0x2e => Value::I32(read!(i16).into()),
            0x2f => Value::I32(read!(u16).into()),
            0x30 => Value::I64(read!(i8).into()),
            0x31 => Value::I64(read!(u8).into()),
            0x32 => Value::I64(read!(i16).into()),
            0x33 => Value::I64(read!(u16).into()),
            0x34 => Value::I64(read!(i32).into()),
            0x35 => Value::I64(read!(u32).into()),
            _ => {
                let op = op - 0xfd00;
                let mut raw = [0; 16];
                self.read_into(linked, m, at, &mut raw[..simd::load_size(op)])?;
                Value::V128(simd::load(op, u128::from_le_bytes(raw)))
            }
        };
        self.stack.push(v);
        Ok(())
    }

    pub(super) fn store(
        &mut self,
        linked: &Linked,
        op: u16,
        m: usize,
        offset: u64,
    ) -> Result<(), Error> {
        let v = self.pop();
        let at = self.pop_u64().checked_add(offset).ok_or_else(oob_memory)?;
        match (op, v) {
            (0x36, Value::I32(x)) => self.write(linked, m, at, x.to_le_bytes()),
            (0x37, Value::I64(x)) => self.write(linked, m, at, x.to_le_bytes()),
            (0x38, Value::F32(x)) => self.write(linked, m, at, x.to_le_bytes()),
            (0x39, Value::F64(x)) => self.write(linked, m, at, x.to_le_bytes()),
            (0x3a, Value::I32(x)) => self.write(linked, m, at, [x as u8]),
            (0x3b, Value::I32(x)) => self.write(linked, m, at, (x as u16).to_le_bytes()),
            (0x3c, Value::I64(x)) => self.write(linked, m, at, [x as u8]),
            (0x3d, Value::I64(x)) => self.write(linked, m, at, (x as u16).to_le_bytes()),
            (0x3e, Value::I64(x)) => self.write(linked, m, at, (x as u32).to_le_bytes()),
            (_, Value::V128(x)) => self.write(linked, m, at, x.to_le_bytes()),
            (op, v) => unreachable!("validated store 0x{op:x} of {v:?}"),
        }
    }

    pub(super) fn lane_access(
        &mut self,
        linked: &Linked,
        op: u16,
        m: usize,
        offset: u64,
        lane: u8,
    ) -> Result<(), Error> {
        let v = self.pop().v128();
        let at = self.pop_u64().checked_add(offset).ok_or_else(oob_memory)?;
        let size = 1usize << ((op - 0x54) % 4);
        let start = usize::from(lane) * size;
        let mut lanes = v.to_le_bytes();
        if op <= 0x57 {
            self.read_into(linked, m, at, &mut lanes[start..start + size])?;
            self.stack.push(Value::V128(u128::from_le_bytes(lanes)));
            Ok(())
        } else {
            self.write_from(linked, m, at, &lanes[start..start + size])
        }
    }
}
