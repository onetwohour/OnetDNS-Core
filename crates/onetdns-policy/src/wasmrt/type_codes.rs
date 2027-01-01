use super::reader::Reader;
use super::types::{
    CompType, FieldType, FuncType, GlobalType, HeapType, MemType, RefType, StorageType, SubType,
    TableType, TypeMap, ValType,
};
use super::Error;

// The JS API's limits, so modules other engines take load here too.
const MAX_PARAMS: u32 = 1_000;
const MAX_RESULTS: u32 = 1_000;
const MAX_FIELDS: u32 = 10_000;
const MAX_PAGES32: u64 = 1 << 16;
const MAX_PAGES64: u64 = 1 << 48;

type Resolve<'a> = &'a dyn Fn(u32) -> Result<HeapType, Error>;

pub(crate) fn heap_type(r: &mut Reader<'_>, index: Resolve<'_>) -> Result<HeapType, Error> {
    let abstract_type = match r.peek()? {
        0x70 => HeapType::Func,
        0x73 => HeapType::NoFunc,
        0x6f => HeapType::Extern,
        0x72 => HeapType::NoExtern,
        0x6e => HeapType::Any,
        0x6d => HeapType::Eq,
        0x6c => HeapType::I31,
        0x6b => HeapType::Struct,
        0x6a => HeapType::Array,
        0x71 => HeapType::None,
        0x69 => HeapType::Exn,
        0x74 => HeapType::NoExn,
        _ => {
            let i = r.s33()?;
            if i < 0 {
                return Err(Error::malformed("malformed heap type"));
            }
            return index(i as u32);
        }
    };
    r.byte()?;
    Ok(abstract_type)
}

pub(crate) fn ref_type(r: &mut Reader<'_>, index: Resolve<'_>) -> Result<RefType, Error> {
    match r.peek()? {
        0x63 | 0x64 => {
            let nullable = r.byte()? == 0x63;
            Ok(RefType {
                nullable,
                heap: heap_type(r, index)?,
            })
        }
        0x69..=0x74 => Ok(RefType::null(heap_type(r, index)?)),
        _ => Err(Error::malformed("malformed reference type")),
    }
}

pub(crate) fn val_type(r: &mut Reader<'_>, index: Resolve<'_>) -> Result<ValType, Error> {
    let t = match r.peek()? {
        0x7f => ValType::I32,
        0x7e => ValType::I64,
        0x7d => ValType::F32,
        0x7c => ValType::F64,
        0x7b => ValType::V128,
        0x63 | 0x64 | 0x69..=0x74 => return Ok(ValType::Ref(ref_type(r, index)?)),
        _ => return Err(Error::malformed("malformed value type")),
    };
    r.byte()?;
    Ok(t)
}

pub(crate) fn block_type(
    r: &mut Reader<'_>,
    types: &TypeMap,
) -> Result<(Box<[ValType]>, Box<[ValType]>), Error> {
    let b = r.peek()?;
    if b == 0x40 {
        r.byte()?;
        return Ok((Box::new([]), Box::new([])));
    }
    // A one-byte negative s33 is a value type; a type index is never negative.
    if b & 0xc0 == 0x40 {
        let t = val_type(r, &|i| types.heap(i))?;
        return Ok((Box::new([]), Box::new([t])));
    }
    let i = r.s33()?;
    if i < 0 {
        return Err(Error::malformed("malformed block type"));
    }
    let f = types.func(u32::try_from(i).map_err(|_| Error::invalid("unknown type"))?)?;
    Ok((f.params.clone(), f.results.clone()))
}

fn mutability(r: &mut Reader<'_>) -> Result<bool, Error> {
    match r.byte()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::malformed("malformed mutability")),
    }
}

fn limits(r: &mut Reader<'_>) -> Result<(bool, u64, Option<u64>), Error> {
    let flags = r.byte()?;
    let is64 = match flags {
        0 | 1 => false,
        4 | 5 => true,
        _ => return Err(Error::malformed("malformed limits flags")),
    };
    let min = r.u64()?;
    let max = if flags & 1 != 0 { Some(r.u64()?) } else { None };
    if max.is_some_and(|max| min > max) {
        return Err(Error::invalid(
            "size minimum must not be greater than maximum",
        ));
    }
    Ok((is64, min, max))
}

pub(crate) fn table_type(r: &mut Reader<'_>, types: &TypeMap) -> Result<TableType, Error> {
    let elem = ref_type(r, &|i| types.heap(i))?;
    let (is64, min, max) = limits(r)?;
    let cap = if is64 { u64::MAX } else { u64::from(u32::MAX) };
    if min > cap || max.is_some_and(|m| m > cap) {
        return Err(Error::invalid("table size must be at most 2^32-1"));
    }
    Ok(TableType {
        elem,
        is64,
        min,
        max,
    })
}

pub(crate) fn mem_type(r: &mut Reader<'_>) -> Result<MemType, Error> {
    let (is64, min, max) = limits(r)?;
    let cap = if is64 { MAX_PAGES64 } else { MAX_PAGES32 };
    if min > cap || max.is_some_and(|m| m > cap) {
        return Err(Error::invalid(if is64 {
            "memory size must be at most 2^48 pages"
        } else {
            "memory size must be at most 65536 pages (4GiB)"
        }));
    }
    Ok(MemType { is64, min, max })
}

pub(crate) fn global_type(r: &mut Reader<'_>, types: &TypeMap) -> Result<GlobalType, Error> {
    let ty = val_type(r, &|i| types.heap(i))?;
    let mutable = mutability(r)?;
    Ok(GlobalType { ty, mutable })
}

fn field_type(r: &mut Reader<'_>, index: Resolve<'_>) -> Result<FieldType, Error> {
    let storage = match r.peek()? {
        0x78 => {
            r.byte()?;
            StorageType::I8
        }
        0x77 => {
            r.byte()?;
            StorageType::I16
        }
        _ => StorageType::Val(val_type(r, index)?),
    };
    let mutable = mutability(r)?;
    Ok(FieldType { storage, mutable })
}

fn val_types(r: &mut Reader<'_>, max: u32, index: Resolve<'_>) -> Result<Box<[ValType]>, Error> {
    let n = r.count(max, "parameters or results")?;
    (0..n).map(|_| val_type(r, index)).collect()
}

pub(crate) fn sub_type(r: &mut Reader<'_>, index: Resolve<'_>) -> Result<SubType, Error> {
    let (is_final, supertype) = match r.peek()? {
        b @ (0x4f | 0x50) => {
            r.byte()?;
            let n = r.u32()?;
            if n > 1 {
                return Err(Error::invalid("multiple supertypes"));
            }
            let sup = if n == 1 { Some(index(r.u32()?)?) } else { None };
            (b == 0x4f, sup)
        }
        _ => (true, None),
    };
    let comp = match r.byte()? {
        0x60 => CompType::Func(FuncType {
            params: val_types(r, MAX_PARAMS, index)?,
            results: val_types(r, MAX_RESULTS, index)?,
        }),
        0x5f => {
            let n = r.count(MAX_FIELDS, "struct fields")?;
            CompType::Struct(
                (0..n)
                    .map(|_| field_type(r, index))
                    .collect::<Result<_, _>>()?,
            )
        }
        0x5e => CompType::Array(field_type(r, index)?),
        _ => return Err(Error::malformed("malformed composite type")),
    };
    Ok(SubType {
        is_final,
        supertype,
        comp,
    })
}
