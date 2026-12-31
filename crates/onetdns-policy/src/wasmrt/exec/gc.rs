use std::ops::Range;

use super::memory::{oob_memory, span};
use super::table::oob_table;
use super::{room, units_for, InstData, Linked, Settled, State};
use crate::wasmrt::op::{Cast, Extend, Op};
use crate::wasmrt::types::{HeapType, StorageType, TypeInfo, ValType};
use crate::wasmrt::value::{Ref, Value};
use crate::wasmrt::Error;

#[derive(Clone, Copy)]
struct StructObj {
    ty: &'static TypeInfo,
    at: usize,
}

#[derive(Clone, Copy)]
struct ArrayObj {
    ty: &'static TypeInfo,
    at: usize,
    len: usize,
}

#[derive(Clone, Copy)]
pub(super) struct ExnObj {
    pub(super) tag: u32,
    pub(super) at: usize,
    pub(super) len: usize,
}

#[derive(Clone, Default)]
pub(super) struct Objects {
    structs: Vec<StructObj>,
    arrays: Vec<ArrayObj>,
    pub(super) exns: Vec<ExnObj>,
    pub(super) values: Vec<Value>,
    refs: Vec<Ref>,
    bytes: Vec<u8>,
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

fn write_num(v: Value, out: &mut [u8]) {
    let le = match v {
        Value::I32(x) => u128::from(x as u32),
        Value::I64(x) => u128::from(x as u64),
        Value::F32(x) => u128::from(x),
        Value::F64(x) => u128::from(x),
        Value::V128(x) => x,
        Value::Ref(_) => unreachable!("references live in reference arrays"),
    };
    out.copy_from_slice(&le.to_le_bytes()[..out.len()]);
}

fn read_num(storage: StorageType, bytes: &[u8]) -> Value {
    let mut le = [0; 16];
    le[..bytes.len()].copy_from_slice(bytes);
    let raw = u128::from_le_bytes(le);
    match storage.unpacked() {
        ValType::I32 => Value::I32(raw as i32),
        ValType::I64 => Value::I64(raw as i64),
        ValType::F32 => Value::F32(raw as u32),
        ValType::F64 => Value::F64(raw as u64),
        ValType::V128 => Value::V128(raw),
        ValType::Ref(_) => unreachable!("references live in reference arrays"),
    }
}

fn fill(out: &mut [u8], one: &[u8]) {
    let mut done = one.len().min(out.len());
    out[..done].copy_from_slice(&one[..done]);
    while done < out.len() {
        let more = done.min(out.len() - done);
        out.copy_within(..more, done);
        done += more;
    }
}

impl ArrayObj {
    fn storage(&self) -> StorageType {
        self.ty.element().expect("array type").storage
    }

    fn holds_refs(&self) -> bool {
        matches!(self.storage(), StorageType::Val(ValType::Ref(_)))
    }

    fn part(&self, start: usize, len: usize) -> Result<Range<usize>, Error> {
        let part = span(start, len, self.len).ok_or_else(oob_array)?;
        let size = if self.holds_refs() {
            1
        } else {
            self.storage().size()
        };
        Ok(self.at + part.start * size..self.at + part.end * size)
    }
}

impl Objects {
    pub(super) fn units(&self) -> u64 {
        units_for::<StructObj>(self.structs.len())
            + units_for::<ArrayObj>(self.arrays.len())
            + units_for::<ExnObj>(self.exns.len())
            + units_for::<Value>(self.values.len())
            + units_for::<Ref>(self.refs.len())
            + units_for::<u8>(self.bytes.len())
    }

    pub(super) fn bytes(&self) -> usize {
        room(&self.structs)
            + room(&self.arrays)
            + room(&self.exns)
            + room(&self.values)
            + room(&self.refs)
            + room(&self.bytes)
    }

    pub(super) fn clear(&mut self) {
        self.structs.clear();
        self.arrays.clear();
        self.exns.clear();
        self.values.clear();
        self.refs.clear();
        self.bytes.clear();
    }

    fn fill(&mut self, array: ArrayObj, part: Range<usize>, v: Value) {
        if let Value::Ref(r) = v {
            self.refs[part].fill(r);
            return;
        }
        let mut one = [0; 16];
        let one = &mut one[..array.storage().size()];
        write_num(v, one);
        fill(&mut self.bytes[part], one);
    }
}

pub(super) fn find<'a>(
    settled: &'a Settled,
    heap: &'a Objects,
    number: u32,
    count: fn(&Objects) -> usize,
) -> (&'a Objects, usize) {
    let number = number as usize;
    match number.checked_sub(count(&settled.objects)) {
        Some(own) => (heap, own),
        None => (&settled.objects, number),
    }
}

impl State {
    pub(super) fn ref_test(&self, linked: &Linked, r: Ref, cast: &Cast) -> bool {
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
            H::Def(_) => {
                let target = cast.def.expect("a defined type");
                self.type_of(linked, r)
                    .is_some_and(|ty| ty.is_sub_of(target))
            }
        }
    }

    fn type_of(&self, linked: &Linked, r: Ref) -> Option<&'static TypeInfo> {
        match r {
            Ref::Struct(s) => {
                let (objects, s) = find(&self.settled, &self.heap, s, |o| o.structs.len());
                Some(objects.structs[s].ty)
            }
            Ref::Array(a) => Some(self.array(a).1.ty),
            Ref::Func(f) => Some(linked.funcs[f as usize].ty),
            _ => None,
        }
    }

    fn array(&self, a: u32) -> (&Objects, ArrayObj) {
        let (objects, a) = find(&self.settled, &self.heap, a, |o| o.arrays.len());
        (objects, objects.arrays[a])
    }

    fn among(&mut self, number: u32, count: fn(&Objects) -> usize) -> Result<&mut Objects, Error> {
        if (number as usize) < count(&self.settled.objects) {
            return Ok(&mut self.settled_mut()?.objects);
        }
        Ok(&mut self.heap)
    }

    fn number(&self, count: fn(&Objects) -> usize) -> Result<u32, Error> {
        u32::try_from(count(&self.settled.objects) + count(&self.heap))
            .map_err(|_| Error::limit("too many GC objects"))
    }

    pub(super) fn new_exception(&mut self, linked: &Linked, tag: u32) -> Result<u32, Error> {
        let ty = linked.tags[tag as usize].func().expect("function type");
        let len = ty.params.len();
        self.charge_for::<Value>(len)?;
        let number = self.number(|o| o.exns.len())?;
        let at = self.heap.values.len();
        let args = self.stack.len() - len;
        self.heap.values.extend(self.stack.drain(args..));
        self.heap.exns.push(ExnObj { tag, at, len });
        Ok(number)
    }

    fn new_struct(&mut self, ty: &'static TypeInfo, given: bool) -> Result<(), Error> {
        let fields = ty.fields().expect("struct type");
        self.charge_for::<Value>(fields.len())?;
        let number = self.number(|o| o.structs.len())?;
        let at = self.heap.values.len();
        if given {
            let args = self.stack.len() - fields.len();
            let args = self.stack.drain(args..).zip(fields);
            let packed = args.map(|(v, field)| pack(field.storage, v));
            self.heap.values.extend(packed);
        } else {
            let zeros = fields.iter().map(|field| field.storage.unpacked());
            self.heap.values.extend(zeros.map(Value::default_for));
        }
        self.heap.structs.push(StructObj { ty, at });
        self.stack.push(Value::Ref(Ref::Struct(number)));
        Ok(())
    }

    fn new_array(&mut self, ty: &'static TypeInfo, len: usize) -> Result<(Ref, ArrayObj), Error> {
        let number = self.number(|o| o.arrays.len())?;
        let mut array = ArrayObj { ty, at: 0, len };
        if array.holds_refs() {
            self.charge_for::<Ref>(len)?;
            array.at = self.heap.refs.len();
            self.heap.refs.resize(array.at + len, Ref::Null);
        } else {
            let size = len.checked_mul(array.storage().size());
            let size = size.ok_or_else(Error::out_of_fuel)?;
            self.charge_for::<u8>(size)?;
            array.at = self.heap.bytes.len();
            self.heap.bytes.resize(array.at + size, 0);
        }
        self.heap.arrays.push(array);
        Ok((Ref::Array(number), array))
    }

    fn pop_struct(&mut self) -> Result<u32, Error> {
        match self.pop_ref() {
            Ref::Struct(s) => Ok(s),
            Ref::Null => Err(Error::trap("null structure reference")),
            other => unreachable!("validated struct operand {other:?}"),
        }
    }

    fn pop_array(&mut self) -> Result<u32, Error> {
        match self.pop_ref() {
            Ref::Array(a) => Ok(a),
            Ref::Null => Err(Error::trap("null array reference")),
            other => unreachable!("validated array operand {other:?}"),
        }
    }

    fn write_array(&mut self, a: u32, start: usize, len: usize, v: Value) -> Result<(), Error> {
        let array = self.array(a).1;
        let part = array.part(start, len)?;
        match v {
            Value::Ref(_) => self.charge_for::<Ref>(part.len())?,
            _ => self.charge_for::<u8>(part.len())?,
        }
        self.among(a, |o| o.arrays.len())?.fill(array, part, v);
        Ok(())
    }

    fn copy_array(
        &mut self,
        (dst, d): (u32, usize),
        (src, s): (u32, usize),
        n: usize,
    ) -> Result<(), Error> {
        let array = self.array(src).1;
        let from = array.part(s, n)?;
        let to = self.array(dst).1.part(d, n)?;
        if array.holds_refs() {
            self.charge_for::<Ref>(n)?;
            let refs = self.array(src).0.refs[from].to_vec();
            self.among(dst, |o| o.arrays.len())?.refs[to].copy_from_slice(&refs);
        } else {
            self.charge_for::<u8>(from.len())?;
            let bytes = self.array(src).0.bytes[from].to_vec();
            self.among(dst, |o| o.arrays.len())?.bytes[to].copy_from_slice(&bytes);
        }
        Ok(())
    }

    #[expect(clippy::too_many_lines, reason = "one arm per GC opcode")]
    pub(super) fn gc_op(&mut self, linked: &Linked, inst: &InstData, op: &Op) -> Result<(), Error> {
        let types = &inst.module.types;
        match op {
            Op::StructNew(ty) => self.new_struct(types.info(*ty)?, true)?,
            Op::StructNewDefault(ty) => self.new_struct(types.info(*ty)?, false)?,
            Op::StructGet { ty, field, ext } => {
                let s = self.pop_struct()?;
                let field = *field as usize;
                let storage = types.info(*ty)?.fields().expect("struct type")[field].storage;
                let (objects, s) = find(&self.settled, &self.heap, s, |o| o.structs.len());
                let v = objects.values[objects.structs[s].at + field];
                self.stack.push(unpack(storage, v, *ext));
            }
            Op::StructSet { ty, field } => {
                let v = self.pop();
                let s = self.pop_struct()?;
                let field = *field as usize;
                let storage = types.info(*ty)?.fields().expect("struct type")[field].storage;
                let (objects, i) = find(&self.settled, &self.heap, s, |o| o.structs.len());
                let at = objects.structs[i].at + field;
                self.among(s, |o| o.structs.len())?.values[at] = pack(storage, v);
            }
            Op::ArrayNew(ty) => {
                let n = self.pop_len();
                let v = self.pop();
                let (r, array) = self.new_array(types.info(*ty)?, n)?;
                self.heap.fill(array, array.part(0, n)?, v);
                self.stack.push(Value::Ref(r));
            }
            Op::ArrayNewDefault(ty) => {
                let n = self.pop_len();
                let (r, _) = self.new_array(types.info(*ty)?, n)?;
                self.stack.push(Value::Ref(r));
            }
            Op::ArrayNewFixed { ty, len } => {
                let n = *len as usize;
                let (r, array) = self.new_array(types.info(*ty)?, n)?;
                let first = self.stack.len() - n;
                for (i, v) in self.stack.drain(first..).enumerate() {
                    self.heap.fill(array, array.part(i, 1)?, v);
                }
                self.stack.push(Value::Ref(r));
            }
            Op::ArrayNewData { ty, data } => {
                let n = self.pop_len();
                let s = self.pop_len();
                let info = types.info(*ty)?;
                let size = info.element().expect("array type").storage.size();
                let bytes = self.segment(inst, *data);
                let len = n.checked_mul(size).ok_or_else(oob_memory)?;
                let from = span(s, len, bytes.len()).ok_or_else(oob_memory)?;
                let (r, array) = self.new_array(info, n)?;
                self.heap.bytes[array.part(0, n)?].copy_from_slice(&bytes[from]);
                self.stack.push(Value::Ref(r));
            }
            Op::ArrayNewElem { ty, elem } => {
                let n = self.pop_len();
                let s = self.pop_len();
                let refs = self.elem_segment(linked, inst, *elem);
                let from = span(s, n, refs.len()).ok_or_else(oob_table)?;
                let (r, array) = self.new_array(types.info(*ty)?, n)?;
                self.heap.refs[array.part(0, n)?].copy_from_slice(&refs[from]);
                self.stack.push(Value::Ref(r));
            }
            Op::ArrayGet(ext) => {
                let i = self.pop_len();
                let a = self.pop_array()?;
                let (objects, array) = self.array(a);
                let part = array.part(i, 1)?;
                let v = if array.holds_refs() {
                    Value::Ref(objects.refs[part.start])
                } else {
                    let storage = array.storage();
                    unpack(storage, read_num(storage, &objects.bytes[part]), *ext)
                };
                self.stack.push(v);
            }
            Op::ArraySet => {
                let v = self.pop();
                let i = self.pop_len();
                let a = self.pop_array()?;
                self.write_array(a, i, 1, v)?;
            }
            Op::ArrayLen => {
                let a = self.pop_array()?;
                let len = self.array(a).1.len;
                self.stack.push(Value::I32(len as i32));
            }
            Op::ArrayFill => {
                let n = self.pop_len();
                let v = self.pop();
                let d = self.pop_len();
                let a = self.pop_array()?;
                self.write_array(a, d, n, v)?;
            }
            Op::ArrayCopy => {
                let n = self.pop_len();
                let s = self.pop_len();
                let src = self.pop_array()?;
                let d = self.pop_len();
                let dst = self.pop_array()?;
                self.copy_array((dst, d), (src, s), n)?;
            }
            Op::ArrayInitData(data) => {
                let n = self.pop_len();
                let s = self.pop_len();
                let d = self.pop_len();
                let a = self.pop_array()?;
                let to = self.array(a).1.part(d, n)?;
                let bytes = self.segment(inst, *data);
                let from = span(s, to.len(), bytes.len()).ok_or_else(oob_memory)?;
                self.charge_for::<u8>(to.len())?;
                let objects = self.among(a, |o| o.arrays.len())?;
                objects.bytes[to].copy_from_slice(&bytes[from]);
            }
            Op::ArrayInitElem(elem) => {
                let n = self.pop_len();
                let s = self.pop_len();
                let d = self.pop_len();
                let a = self.pop_array()?;
                let to = self.array(a).1.part(d, n)?;
                let refs = self.elem_segment(linked, inst, *elem);
                let from = span(s, n, refs.len()).ok_or_else(oob_table)?;
                self.charge_for::<Ref>(n)?;
                let objects = self.among(a, |o| o.arrays.len())?;
                objects.refs[to].copy_from_slice(&refs[from]);
            }
            Op::RefI31 => {
                let v = self.pop().i32() as u32 & 0x7fff_ffff;
                self.stack.push(Value::Ref(Ref::I31(v)));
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
