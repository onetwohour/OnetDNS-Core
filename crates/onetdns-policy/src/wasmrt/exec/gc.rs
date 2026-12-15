//! GC objects: the struct and array heap, the instructions that make and read objects, and
//! reference tests.

use super::memory::{oob_memory, oob_table, span};
use super::{InstData, Store};
use crate::wasmrt::op::{Cast, Extend, Op};
use crate::wasmrt::types::{HeapType, StorageType, TypeInfo, Types, ValType};
use crate::wasmrt::value::{Ref, Value};
use crate::wasmrt::Error;

pub(super) struct StructObj {
    ty: &'static TypeInfo,
    fields: Box<[Value]>,
}

enum ArrayData {
    /// Elements of a numeric or vector type, little-endian, `size` bytes each.
    Num(Vec<u8>),
    Ref(Vec<Ref>),
}

pub(super) struct ArrayObj {
    ty: &'static TypeInfo,
    storage: StorageType,
    data: ArrayData,
}

fn oob_array() -> Error {
    Error::trap("out of bounds array access")
}

fn pack(storage: StorageType, v: Value) -> Value {
    match storage {
        StorageType::I8 => Value::I32(v.i32() & 0xff),
        StorageType::I16 => Value::I32(v.i32() & 0xffff),
        StorageType::Val(_) => v,
    }
}

fn unpack(storage: StorageType, v: Value, ext: Extend) -> Value {
    let bits = match storage {
        StorageType::I8 => 8,
        StorageType::I16 => 16,
        StorageType::Val(_) => return v,
    };
    let x = v.i32();
    Value::I32(match ext {
        Extend::Signed => (x << (32 - bits)) >> (32 - bits),
        _ => x,
    })
}

fn default_field(storage: StorageType) -> Value {
    Value::default_for(storage.unpacked())
}

fn write_num(storage: StorageType, v: Value, out: &mut [u8]) {
    match (storage, v) {
        (StorageType::I8, Value::I32(x)) => out[0] = x as u8,
        (StorageType::I16, Value::I32(x)) => out.copy_from_slice(&(x as u16).to_le_bytes()),
        (_, Value::I32(x)) => out.copy_from_slice(&x.to_le_bytes()),
        (_, Value::I64(x)) => out.copy_from_slice(&x.to_le_bytes()),
        (_, Value::F32(x)) => out.copy_from_slice(&x.to_le_bytes()),
        (_, Value::F64(x)) => out.copy_from_slice(&x.to_le_bytes()),
        (_, Value::V128(x)) => out.copy_from_slice(&x.to_le_bytes()),
        (_, Value::Ref(_)) => unreachable!("references live in reference arrays"),
    }
}

fn read_num(storage: StorageType, b: &[u8]) -> Value {
    match storage {
        StorageType::I8 => Value::I32(i32::from(b[0])),
        StorageType::I16 => Value::I32(i32::from(u16::from_le_bytes([b[0], b[1]]))),
        StorageType::Val(ValType::I32) => Value::I32(i32::from_le_bytes(b.try_into().expect("4"))),
        StorageType::Val(ValType::F32) => Value::F32(u32::from_le_bytes(b.try_into().expect("4"))),
        StorageType::Val(ValType::I64) => Value::I64(i64::from_le_bytes(b.try_into().expect("8"))),
        StorageType::Val(ValType::F64) => Value::F64(u64::from_le_bytes(b.try_into().expect("8"))),
        StorageType::Val(ValType::V128) => {
            Value::V128(u128::from_le_bytes(b.try_into().expect("16")))
        }
        StorageType::Val(ValType::Ref(_)) => unreachable!("references live in reference arrays"),
    }
}

impl ArrayObj {
    fn len(&self) -> usize {
        match &self.data {
            ArrayData::Num(b) => b.len() / self.storage.size(),
            ArrayData::Ref(r) => r.len(),
        }
    }

    fn get(&self, i: usize) -> Value {
        match &self.data {
            ArrayData::Num(b) => {
                let size = self.storage.size();
                read_num(self.storage, &b[i * size..(i + 1) * size])
            }
            ArrayData::Ref(r) => Value::Ref(r[i]),
        }
    }

    fn set(&mut self, i: usize, v: Value) {
        let size = self.storage.size();
        match &mut self.data {
            ArrayData::Num(b) => write_num(self.storage, v, &mut b[i * size..(i + 1) * size]),
            ArrayData::Ref(r) => r[i] = v.reference(),
        }
    }
}

impl Store {
    pub(super) fn ref_test(&self, r: Ref, cast: &Cast, inst: &InstData) -> bool {
        use HeapType as H;
        if r.is_null() {
            return cast.nullable;
        }
        match cast.heap {
            H::Any => matches!(
                r,
                Ref::I31(_) | Ref::Struct(_) | Ref::Array(_) | Ref::Host(_)
            ),
            H::Eq => matches!(r, Ref::I31(_) | Ref::Struct(_) | Ref::Array(_)),
            H::I31 => matches!(r, Ref::I31(_)),
            H::Struct => matches!(r, Ref::Struct(_)),
            H::Array => matches!(r, Ref::Array(_)),
            H::Func => matches!(r, Ref::Func(_)),
            H::Exn => matches!(r, Ref::Exn(_)),
            H::Extern => matches!(
                r,
                Ref::Extern(_) | Ref::ExternI31(_) | Ref::ExternStruct(_) | Ref::ExternArray(_)
            ),
            H::None | H::NoFunc | H::NoExtern | H::NoExn | H::Rec(_) => false,
            H::Def(id) => {
                let target = inst.module.types.get(id);
                match r {
                    Ref::Struct(s) => self.structs[s as usize].ty.is_sub_of(target),
                    Ref::Array(a) => self.arrays[a as usize].ty.is_sub_of(target),
                    Ref::Func(f) => self.funcs[f as usize].ty.is_sub_of(target),
                    _ => false,
                }
            }
        }
    }

    fn alloc_array(&mut self, info: &'static TypeInfo, data: ArrayData) -> Result<(), Error> {
        let storage = info.element().expect("array type").storage;
        let idx = u32::try_from(self.arrays.len()).map_err(|_| Error::limit("too many arrays"))?;
        self.arrays.push(ArrayObj {
            ty: info,
            storage,
            data,
        });
        self.stack.push(Value::Ref(Ref::Array(idx)));
        Ok(())
    }

    /// Charges the heap for `n` elements of `storage` before they are allocated.
    fn reserve_array(&mut self, storage: StorageType, n: u64) -> Result<(), Error> {
        let elem = match storage.unpacked() {
            ValType::Ref(_) => std::mem::size_of::<Ref>() as u64,
            _ => storage.size() as u64,
        };
        let bytes = n
            .checked_mul(elem)
            .ok_or_else(|| Error::limit("WASM GC heap limit exceeded"))?;
        self.charge_gc(bytes.saturating_add(32))?;
        self.charge_fuel(bytes / 64)
    }

    fn array_filled(&mut self, info: &'static TypeInfo, v: Value, n: u64) -> Result<(), Error> {
        let storage = info.element().expect("array type").storage;
        self.reserve_array(storage, n)?;
        let data = match v {
            Value::Ref(r) => ArrayData::Ref(vec![r; n as usize]),
            v => {
                let size = storage.size();
                let mut one = [0u8; 16];
                write_num(storage, v, &mut one[..size]);
                ArrayData::Num(one[..size].repeat(n as usize))
            }
        };
        self.alloc_array(info, data)
    }

    fn struct_ref(&mut self) -> Result<usize, Error> {
        match self.pop_ref() {
            Ref::Struct(s) => Ok(s as usize),
            Ref::Null => Err(Error::trap("null structure reference")),
            other => unreachable!("validated struct operand {other:?}"),
        }
    }

    fn array_ref(&mut self) -> Result<usize, Error> {
        match self.pop_ref() {
            Ref::Array(a) => Ok(a as usize),
            Ref::Null => Err(Error::trap("null array reference")),
            other => unreachable!("validated array operand {other:?}"),
        }
    }

    /// The instructions that allocate or read GC objects, shared by bodies and constant
    /// expressions.
    #[expect(clippy::too_many_lines, reason = "one arm per GC opcode")]
    pub(super) fn gc_op(&mut self, inst: &InstData, op: &Op) -> Result<(), Error> {
        let types = &inst.module.types;
        match op {
            Op::StructNew(ty) | Op::StructNewDefault(ty) => {
                let info = types.info(*ty)?;
                let fields = info.fields().expect("struct type");
                self.charge_gc(16 + 16 * fields.len() as u64)?;
                let values: Box<[Value]> = if matches!(op, Op::StructNew(_)) {
                    let at = self.stack.len() - fields.len();
                    let vals = self
                        .stack
                        .drain(at..)
                        .zip(fields.iter())
                        .map(|(v, f)| pack(f.storage, v))
                        .collect();
                    vals
                } else {
                    fields.iter().map(|f| default_field(f.storage)).collect()
                };
                let idx = u32::try_from(self.structs.len())
                    .map_err(|_| Error::limit("too many structs"))?;
                self.structs.push(StructObj {
                    ty: info,
                    fields: values,
                });
                self.stack.push(Value::Ref(Ref::Struct(idx)));
            }
            Op::StructGet { ty, field, ext } => {
                let s = self.struct_ref()?;
                let storage =
                    types.info(*ty)?.fields().expect("struct type")[*field as usize].storage;
                let v = self.structs[s].fields[*field as usize];
                self.stack.push(unpack(storage, v, *ext));
            }
            Op::StructSet { ty, field } => {
                let v = self.pop();
                let s = self.struct_ref()?;
                let storage =
                    types.info(*ty)?.fields().expect("struct type")[*field as usize].storage;
                self.structs[s].fields[*field as usize] = pack(storage, v);
            }
            Op::ArrayNew(ty) => {
                let n = u64::from(self.pop().i32() as u32);
                let v = self.pop();
                self.array_filled(types.info(*ty)?, v, n)?;
            }
            Op::ArrayNewDefault(ty) => {
                let n = u64::from(self.pop().i32() as u32);
                let info = types.info(*ty)?;
                let v = default_field(info.element().expect("array type").storage);
                self.array_filled(info, v, n)?;
            }
            Op::ArrayNewFixed { ty, len } => {
                let info = types.info(*ty)?;
                let storage = info.element().expect("array type").storage;
                self.reserve_array(storage, u64::from(*len))?;
                let at = self.stack.len() - *len as usize;
                let data = match storage.unpacked() {
                    ValType::Ref(_) => {
                        ArrayData::Ref(self.stack.drain(at..).map(Value::reference).collect())
                    }
                    _ => {
                        let size = storage.size();
                        let mut bytes = vec![0u8; size * *len as usize];
                        for (chunk, v) in bytes.chunks_mut(size).zip(self.stack.drain(at..)) {
                            write_num(storage, pack(storage, v), chunk);
                        }
                        ArrayData::Num(bytes)
                    }
                };
                self.alloc_array(info, data)?;
            }
            Op::ArrayNewData { ty, data } => {
                let n = u64::from(self.pop().i32() as u32);
                let s = u64::from(self.pop().i32() as u32);
                let info = types.info(*ty)?;
                let storage = info.element().expect("array type").storage;
                let bytes = self.datas[inst.datas[*data as usize] as usize].clone();
                let len = n
                    .checked_mul(storage.size() as u64)
                    .ok_or_else(oob_memory)?;
                let src = span(s, len, bytes.len()).ok_or_else(oob_memory)?;
                self.reserve_array(storage, n)?;
                self.alloc_array(info, ArrayData::Num(bytes[src].to_vec()))?;
            }
            Op::ArrayNewElem { ty, elem } => {
                let n = u64::from(self.pop().i32() as u32);
                let s = u64::from(self.pop().i32() as u32);
                let info = types.info(*ty)?;
                let e = inst.elems[*elem as usize] as usize;
                let src = span(s, n, self.elems[e].len()).ok_or_else(oob_table)?;
                self.reserve_array(info.element().expect("array type").storage, n)?;
                let refs = self.elems[e][src].to_vec();
                self.alloc_array(info, ArrayData::Ref(refs))?;
            }
            Op::ArrayGet(ext) => {
                let i = self.pop().i32() as u32 as usize;
                let a = self.array_ref()?;
                let arr = &self.arrays[a];
                if i >= arr.len() {
                    return Err(oob_array());
                }
                let v = unpack(arr.storage, arr.get(i), *ext);
                self.stack.push(v);
            }
            Op::ArraySet => {
                let v = self.pop();
                let i = self.pop().i32() as u32 as usize;
                let a = self.array_ref()?;
                let arr = &mut self.arrays[a];
                if i >= arr.len() {
                    return Err(oob_array());
                }
                let v = pack(arr.storage, v);
                arr.set(i, v);
            }
            Op::ArrayLen => {
                let a = self.array_ref()?;
                let n = self.arrays[a].len();
                self.stack.push(Value::I32(n as i32));
            }
            Op::ArrayFill => {
                let n = u64::from(self.pop().i32() as u32);
                let v = self.pop();
                let d = u64::from(self.pop().i32() as u32);
                let a = self.array_ref()?;
                let range = span(d, n, self.arrays[a].len()).ok_or_else(oob_array)?;
                self.charge_fuel(n / 64)?;
                let arr = &mut self.arrays[a];
                let v = pack(arr.storage, v);
                for i in range {
                    arr.set(i, v);
                }
            }
            Op::ArrayCopy => {
                let n = u64::from(self.pop().i32() as u32);
                let s = u64::from(self.pop().i32() as u32);
                let src = self.array_ref()?;
                let d = u64::from(self.pop().i32() as u32);
                let dst = self.array_ref()?;
                let sr = span(s, n, self.arrays[src].len()).ok_or_else(oob_array)?;
                let dr = span(d, n, self.arrays[dst].len()).ok_or_else(oob_array)?;
                self.charge_fuel(n / 64)?;
                match &self.arrays[src].data {
                    ArrayData::Num(b) => {
                        let size = self.arrays[src].storage.size();
                        let part = b[sr.start * size..sr.end * size].to_vec();
                        if let ArrayData::Num(out) = &mut self.arrays[dst].data {
                            out[dr.start * size..dr.end * size].copy_from_slice(&part);
                        }
                    }
                    ArrayData::Ref(r) => {
                        let part = r[sr].to_vec();
                        if let ArrayData::Ref(out) = &mut self.arrays[dst].data {
                            out[dr].copy_from_slice(&part);
                        }
                    }
                }
            }
            Op::ArrayInitData(data) => {
                let n = u64::from(self.pop().i32() as u32);
                let s = u64::from(self.pop().i32() as u32);
                let d = u64::from(self.pop().i32() as u32);
                let a = self.array_ref()?;
                let dr = span(d, n, self.arrays[a].len()).ok_or_else(oob_array)?;
                let size = self.arrays[a].storage.size();
                let bytes = self.datas[inst.datas[*data as usize] as usize].clone();
                let len = n.checked_mul(size as u64).ok_or_else(oob_memory)?;
                let sr = span(s, len, bytes.len()).ok_or_else(oob_memory)?;
                self.charge_fuel(len / 64)?;
                if let ArrayData::Num(out) = &mut self.arrays[a].data {
                    out[dr.start * size..dr.end * size].copy_from_slice(&bytes[sr]);
                }
            }
            Op::ArrayInitElem(elem) => {
                let n = u64::from(self.pop().i32() as u32);
                let s = u64::from(self.pop().i32() as u32);
                let d = u64::from(self.pop().i32() as u32);
                let a = self.array_ref()?;
                let dr = span(d, n, self.arrays[a].len()).ok_or_else(oob_array)?;
                let e = inst.elems[*elem as usize] as usize;
                let sr = span(s, n, self.elems[e].len()).ok_or_else(oob_table)?;
                self.charge_fuel(n / 64)?;
                let (elems, arrays) = (&self.elems, &mut self.arrays);
                if let ArrayData::Ref(out) = &mut arrays[a].data {
                    out[dr].copy_from_slice(&elems[e][sr]);
                }
            }
            Op::RefI31 => {
                let v = self.pop().i32();
                self.stack
                    .push(Value::Ref(Ref::I31(v as u32 & 0x7fff_ffff)));
            }
            Op::I31Get(ext) => {
                let v = match self.pop_ref() {
                    Ref::I31(v) => v,
                    Ref::Null => return Err(Error::trap("null i31 reference")),
                    other => unreachable!("validated i31 operand {other:?}"),
                };
                let v = if *ext == Extend::Signed {
                    ((v << 1) as i32) >> 1
                } else {
                    v as i32
                };
                self.stack.push(Value::I32(v));
            }
            Op::AnyConvertExtern => {
                let r = self.pop_ref().internalize();
                self.stack.push(Value::Ref(r));
            }
            Op::ExternConvertAny => {
                let r = self.pop_ref().externalize();
                self.stack.push(Value::Ref(r));
            }
            other => unreachable!("not a GC op: {other:?}"),
        }
        Ok(())
    }
}
