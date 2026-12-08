//! Linear memories and tables: bounds checks, loads and stores, growth, and copying in
//! from segments.

use super::Store;
use crate::wasmrt::module::PAGE;
use crate::wasmrt::value::{Ref, Value};
use crate::wasmrt::{simd, Error};

pub(super) fn oob_memory() -> Error {
    Error::trap("out of bounds memory access")
}

pub(super) fn oob_table() -> Error {
    Error::trap("out of bounds table access")
}

/// `start..start + len` within `size`, or None.
pub(super) fn span(start: u64, len: u64, size: usize) -> Option<std::ops::Range<usize>> {
    let end = start.checked_add(len)?;
    (end <= size as u64).then(|| start as usize..end as usize)
}

impl Store {
    pub(super) fn table_init(
        &mut self,
        table: u32,
        elem: u32,
        d: u64,
        s: u64,
        n: u64,
    ) -> Result<(), Error> {
        let src = span(s, n, self.elems[elem as usize].len()).ok_or_else(oob_table)?;
        let dst = span(d, n, self.tables[table as usize].elems.len()).ok_or_else(oob_table)?;
        self.charge_fuel(n / 64)?;
        let (elems, tables) = (&self.elems, &mut self.tables);
        tables[table as usize].elems[dst].copy_from_slice(&elems[elem as usize][src]);
        Ok(())
    }

    pub(super) fn memory_init(
        &mut self,
        mem: u32,
        data: u32,
        d: u64,
        s: u64,
        n: u64,
    ) -> Result<(), Error> {
        let src = span(s, n, self.datas[data as usize].len()).ok_or_else(oob_memory)?;
        let dst = span(d, n, self.mems[mem as usize].data.len()).ok_or_else(oob_memory)?;
        self.charge_fuel(n / 64)?;
        let bytes = self.datas[data as usize].clone();
        self.mems[mem as usize].data[dst].copy_from_slice(&bytes[src]);
        Ok(())
    }

    /// `Ok(None)` is the -1 a refused grow returns; zeroing the new pages costs fuel like a fill,
    /// and running out of it traps.
    pub(super) fn memory_grow(&mut self, m: usize, n: u64) -> Result<Option<u64>, Error> {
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
    pub(super) fn table_grow(&mut self, t: usize, n: u64, init: Ref) -> Result<Option<u64>, Error> {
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

    pub(super) fn load(&mut self, op: u16, m: usize, offset: u64) -> Result<(), Error> {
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

    pub(super) fn store(&mut self, op: u16, m: usize, offset: u64) -> Result<(), Error> {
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

    pub(super) fn lane_access(
        &mut self,
        op: u16,
        m: usize,
        offset: u64,
        lane: u8,
    ) -> Result<(), Error> {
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
}
