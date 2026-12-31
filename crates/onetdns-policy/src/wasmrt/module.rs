use std::collections::HashSet;

use super::op::{Code, Op};
use super::reader::Reader;
use super::types::{
    self, CompType, FieldType, FuncType, HeapType, RefType, StorageType, SubType, TypeInfo, ValType,
};
use super::validate::{self, Ctx, TypeMap};
use super::Error;

// The JS API's limits, so modules other engines take load here too.
const MAX_TYPES: u32 = 1_000_000;
const MAX_FUNCS: u32 = 1_000_000;
const MAX_IMPORTS: u32 = 100_000;
const MAX_EXPORTS: u32 = 100_000;
const MAX_GLOBALS: u32 = 1_000_000;
const MAX_TABLES: u32 = 100_000;
const MAX_MEMORIES: u32 = 100_000;
const MAX_TAGS: u32 = 1_000_000;
const MAX_SEGMENTS: u32 = 100_000;
const MAX_SEGMENT_ITEMS: u32 = 10_000_000;
const MAX_PARAMS: u32 = 1_000;
const MAX_RESULTS: u32 = 1_000;
const MAX_FIELDS: u32 = 10_000;
const MAX_BODY_BYTES: usize = 7_654_321;

pub(crate) const PAGE: u64 = 65_536;
const MAX_PAGES32: u64 = 1 << 16;
const MAX_PAGES64: u64 = 1 << 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableType {
    pub elem: RefType,
    pub is64: bool,
    pub min: u64,
    pub max: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemType {
    pub is64: bool,
    pub min: u64,
    pub max: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GlobalType {
    pub ty: ValType,
    pub mutable: bool,
}

#[derive(Clone, Debug)]
pub enum ImportKind {
    Func(u32),
    Table(TableType),
    Memory(MemType),
    Global(GlobalType),
    Tag(u32),
}

#[derive(Clone, Debug)]
pub struct Import {
    pub module: String,
    pub name: String,
    pub kind: ImportKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportKind {
    Func,
    Table,
    Memory,
    Global,
    Tag,
}

#[derive(Clone, Debug)]
pub struct Export {
    pub name: String,
    pub kind: ExportKind,
    pub index: u32,
}

#[derive(Debug)]
pub(crate) enum Mode {
    Passive,
    Declarative,
    Active { index: u32, offset: Code },
}

#[derive(Debug)]
pub(crate) enum ElemItems {
    Funcs(Box<[u32]>),
    Exprs(Box<[Code]>),
}

#[derive(Debug)]
pub(crate) struct Elem {
    pub ty: RefType,
    pub items: ElemItems,
    pub mode: Mode,
}

#[derive(Debug)]
pub(crate) struct Data {
    pub bytes: Box<[u8]>,
    pub mode: Mode,
}

pub struct Module {
    pub(crate) types: TypeMap,
    pub(crate) imports: Vec<Import>,
    pub(crate) funcs: Vec<u32>,
    pub(crate) code: Vec<Code>,
    pub(crate) tables: Vec<TableType>,
    pub(crate) table_inits: Vec<Option<Code>>,
    pub(crate) mems: Vec<MemType>,
    pub(crate) globals: Vec<GlobalType>,
    pub(crate) global_inits: Vec<Code>,
    pub(crate) tags: Vec<u32>,
    pub(crate) exports: Vec<Export>,
    pub(crate) start: Option<u32>,
    pub(crate) elems: Vec<Elem>,
    pub(crate) datas: Vec<Data>,
    pub(crate) imported: Counts,
    pub(crate) bytes: usize,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Counts {
    pub funcs: u32,
    pub tables: u32,
    pub mems: u32,
    pub globals: u32,
    pub tags: u32,
}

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

fn table_type(r: &mut Reader<'_>, types: &TypeMap) -> Result<TableType, Error> {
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

fn mem_type(r: &mut Reader<'_>) -> Result<MemType, Error> {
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

fn global_type(r: &mut Reader<'_>, types: &TypeMap) -> Result<GlobalType, Error> {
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

fn sub_type(r: &mut Reader<'_>, index: Resolve<'_>) -> Result<SubType, Error> {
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

fn mark_refs(code: &Code, refs: &mut [bool]) {
    for op in code.ops.iter() {
        if let Op::RefFunc(f) = op {
            refs[*f as usize] = true;
        }
    }
}

struct Builder {
    m: Module,
    refs: Vec<bool>,
    data_count: Option<u32>,
    code_seen: bool,
    room: usize,
}

impl Builder {
    fn pay(&mut self, bytes: usize) -> Result<(), Error> {
        self.m.bytes = self.m.bytes.saturating_add(bytes);
        (self.m.bytes <= self.room)
            .then_some(())
            .ok_or_else(|| Error::limit("module does not fit in memory"))
    }

    fn count<T>(&mut self, r: &mut Reader<'_>, max: u32, what: &str) -> Result<u32, Error> {
        let n = r.count(max, what)?;
        self.pay((n as usize).saturating_mul(size_of::<T>()))?;
        Ok(n)
    }

    fn ctx(&self) -> Ctx<'_> {
        Ctx {
            types: &self.m.types,
            funcs: &self.m.funcs,
            tables: &self.m.tables,
            mems: &self.m.mems,
            globals: &self.m.globals,
            tags: &self.m.tags,
            elems: &[],
            data_count: self.data_count,
            refs: &self.refs,
        }
    }

    fn constant(
        &mut self,
        r: &mut Reader<'_>,
        expected: ValType,
        globals: usize,
    ) -> Result<Code, Error> {
        let room = self.room - self.m.bytes;
        let code = validate::constant(&self.ctx(), r, expected, globals, room)?;
        self.m.bytes += code.bytes;
        if self.refs.len() < self.m.funcs.len() {
            self.refs.resize(self.m.funcs.len(), false);
        }
        mark_refs(&code, &mut self.refs);
        Ok(code)
    }

    fn mark(&mut self, f: u32) {
        if self.refs.len() < self.m.funcs.len() {
            self.refs.resize(self.m.funcs.len(), false);
        }
        self.refs[f as usize] = true;
    }

    fn func_type_index(&self, r: &mut Reader<'_>) -> Result<u32, Error> {
        let t = r.u32()?;
        self.m.types.func(t)?;
        Ok(t)
    }

    fn tag_type_index(&self, r: &mut Reader<'_>) -> Result<u32, Error> {
        if r.byte()? != 0 {
            return Err(Error::malformed("malformed tag attribute"));
        }
        let t = self.func_type_index(r)?;
        if !self.m.types.func(t)?.results.is_empty() {
            return Err(Error::invalid("non-empty tag result type"));
        }
        Ok(t)
    }

    fn types(&mut self, r: &mut Reader<'_>) -> Result<(), Error> {
        self.pay(2 * r.left() * size_of::<FieldType>())?;
        let n = self.count::<(TypeInfo, SubType)>(r, MAX_TYPES, "types")?;
        for _ in 0..n {
            let start = self.m.types.len() as u32;
            let len = if r.peek()? == 0x4e {
                r.byte()?;
                self.count::<(TypeInfo, SubType)>(r, MAX_TYPES, "types")?
            } else {
                1
            };
            if u64::from(start) + u64::from(len) > u64::from(MAX_TYPES) {
                return Err(Error::limit("too many types"));
            }
            let types = &self.m.types;
            let resolve = |i: u32| -> Result<HeapType, Error> {
                if i < start {
                    types.heap(i)
                } else if i - start < len {
                    Ok(HeapType::Rec(i - start))
                } else {
                    Err(Error::invalid("unknown type"))
                }
            };
            let group = (0..len)
                .map(|_| sub_type(r, &resolve))
                .collect::<Result<Vec<_>, _>>()?;
            for info in types::define_group(group).map_err(Error::invalid)? {
                self.pay(size_of_val(&*info.chain))?;
                self.m.types.push(info);
            }
        }
        Ok(())
    }

    fn imports(&mut self, r: &mut Reader<'_>) -> Result<(), Error> {
        let n = self.count::<(Import, GlobalType)>(r, MAX_IMPORTS, "imports")?;
        self.m.imports.reserve_exact(n as usize);
        for _ in 0..n {
            let module = r.name()?;
            let name = r.name()?;
            let kind = match r.byte()? {
                0x00 => {
                    let t = self.func_type_index(r)?;
                    self.m.funcs.push(t);
                    self.m.imported.funcs += 1;
                    ImportKind::Func(t)
                }
                0x01 => {
                    let t = table_type(r, &self.m.types)?;
                    self.m.tables.push(t);
                    self.m.imported.tables += 1;
                    ImportKind::Table(t)
                }
                0x02 => {
                    let t = mem_type(r)?;
                    self.m.mems.push(t);
                    self.m.imported.mems += 1;
                    ImportKind::Memory(t)
                }
                0x03 => {
                    let t = global_type(r, &self.m.types)?;
                    self.m.globals.push(t);
                    self.m.imported.globals += 1;
                    ImportKind::Global(t)
                }
                0x04 => {
                    let t = self.tag_type_index(r)?;
                    self.m.tags.push(t);
                    self.m.imported.tags += 1;
                    ImportKind::Tag(t)
                }
                _ => return Err(Error::malformed("malformed import kind")),
            };
            self.m.imports.push(Import { module, name, kind });
        }
        Ok(())
    }

    fn functions(&mut self, r: &mut Reader<'_>) -> Result<(), Error> {
        let n = self.count::<u32>(r, MAX_FUNCS, "functions")?;
        self.m.funcs.reserve_exact(n as usize);
        for _ in 0..n {
            let t = self.func_type_index(r)?;
            self.m.funcs.push(t);
        }
        if self.m.funcs.len() > MAX_FUNCS as usize {
            return Err(Error::limit("too many functions"));
        }
        self.refs.resize(self.m.funcs.len(), false);
        Ok(())
    }

    fn tables(&mut self, r: &mut Reader<'_>) -> Result<(), Error> {
        let n = self.count::<(TableType, Option<Code>)>(r, MAX_TABLES, "tables")?;
        self.m.tables.reserve_exact(n as usize);
        self.m.table_inits.reserve_exact(n as usize);
        for _ in 0..n {
            let explicit = r.peek()? == 0x40;
            if explicit {
                r.byte()?;
                if r.byte()? != 0 {
                    return Err(Error::malformed("malformed table"));
                }
            }
            let t = table_type(r, &self.m.types)?;
            let init = if explicit {
                let globals = self.m.globals.len();
                Some(self.constant(r, ValType::Ref(t.elem), globals)?)
            } else if !t.elem.nullable {
                return Err(Error::invalid(
                    "type mismatch: table without initializer is not nullable",
                ));
            } else {
                None
            };
            self.m.tables.push(t);
            self.m.table_inits.push(init);
        }
        Ok(())
    }

    fn memories(&mut self, r: &mut Reader<'_>) -> Result<(), Error> {
        let n = self.count::<MemType>(r, MAX_MEMORIES, "memories")?;
        self.m.mems.reserve_exact(n as usize);
        for _ in 0..n {
            let t = mem_type(r)?;
            self.m.mems.push(t);
        }
        Ok(())
    }

    fn tag_section(&mut self, r: &mut Reader<'_>) -> Result<(), Error> {
        let n = self.count::<u32>(r, MAX_TAGS, "tags")?;
        self.m.tags.reserve_exact(n as usize);
        for _ in 0..n {
            let t = self.tag_type_index(r)?;
            self.m.tags.push(t);
        }
        Ok(())
    }

    fn globals(&mut self, r: &mut Reader<'_>) -> Result<(), Error> {
        let n = self.count::<GlobalType>(r, MAX_GLOBALS, "globals")?;
        self.m.globals.reserve_exact(n as usize);
        self.m.global_inits.reserve_exact(n as usize);
        for _ in 0..n {
            let t = global_type(r, &self.m.types)?;
            let globals = self.m.globals.len();
            let init = self.constant(r, t.ty, globals)?;
            self.m.globals.push(t);
            self.m.global_inits.push(init);
        }
        Ok(())
    }

    fn exports(&mut self, r: &mut Reader<'_>) -> Result<(), Error> {
        let n = self.count::<Export>(r, MAX_EXPORTS, "exports")?;
        self.m.exports.reserve_exact(n as usize);
        let mut names = HashSet::new();
        for _ in 0..n {
            let name = r.name()?;
            let kind = r.byte()?;
            let index = r.u32()?;
            let (kind, count, what) = match kind {
                0x00 => (ExportKind::Func, self.m.funcs.len(), "unknown function"),
                0x01 => (ExportKind::Table, self.m.tables.len(), "unknown table"),
                0x02 => (ExportKind::Memory, self.m.mems.len(), "unknown memory"),
                0x03 => (ExportKind::Global, self.m.globals.len(), "unknown global"),
                0x04 => (ExportKind::Tag, self.m.tags.len(), "unknown tag"),
                _ => return Err(Error::malformed("malformed export kind")),
            };
            if index as usize >= count {
                return Err(Error::invalid(what));
            }
            if kind == ExportKind::Func {
                self.mark(index);
            }
            if !names.insert(name.clone()) {
                return Err(Error::invalid("duplicate export name"));
            }
            self.m.exports.push(Export { name, kind, index });
        }
        Ok(())
    }

    fn start(&mut self, r: &mut Reader<'_>) -> Result<(), Error> {
        let f = r.u32()?;
        let t = *self
            .m
            .funcs
            .get(f as usize)
            .ok_or_else(|| Error::invalid("unknown function"))?;
        let ft = self.m.types.func(t)?;
        if !ft.params.is_empty() || !ft.results.is_empty() {
            return Err(Error::invalid("start function"));
        }
        self.m.start = Some(f);
        Ok(())
    }

    fn table_index(&self, t: u32) -> Result<TableType, Error> {
        self.m
            .tables
            .get(t as usize)
            .copied()
            .ok_or_else(|| Error::invalid("unknown table"))
    }

    fn elems(&mut self, r: &mut Reader<'_>) -> Result<(), Error> {
        let n = self.count::<Elem>(r, MAX_SEGMENTS, "element segments")?;
        self.m.elems.reserve_exact(n as usize);
        let all_globals = self.m.globals.len();
        for _ in 0..n {
            let flags = r.u32()?;
            if flags > 7 {
                return Err(Error::malformed("malformed elements segment kind"));
            }
            let active = flags & 1 == 0;
            let explicit_table = flags & 2 != 0;
            let exprs = flags & 4 != 0;
            let mut mode = if !active {
                if explicit_table {
                    Mode::Declarative
                } else {
                    Mode::Passive
                }
            } else {
                let index = if explicit_table { r.u32()? } else { 0 };
                let table = self.table_index(index)?;
                let at = if table.is64 {
                    ValType::I64
                } else {
                    ValType::I32
                };
                let offset = self.constant(r, at, all_globals)?;
                Mode::Active { index, offset }
            };
            // Function indices make (ref func); expressions without a type are funcref.
            let implicit = active && !explicit_table;
            let ty = if exprs {
                if implicit {
                    RefType::null(HeapType::Func)
                } else {
                    let types = &self.m.types;
                    ref_type(r, &|i| types.heap(i))?
                }
            } else {
                if !implicit && r.byte()? != 0x00 {
                    return Err(Error::malformed("malformed element kind"));
                }
                RefType::non_null(HeapType::Func)
            };
            let count = self.count::<u32>(r, MAX_SEGMENT_ITEMS, "elements")?;
            let items = if exprs {
                let mut out = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    out.push(self.constant(r, ValType::Ref(ty), all_globals)?);
                }
                ElemItems::Exprs(out.into())
            } else {
                let mut out = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    let f = r.u32()?;
                    if f as usize >= self.m.funcs.len() {
                        return Err(Error::invalid("unknown function"));
                    }
                    self.mark(f);
                    out.push(f);
                }
                ElemItems::Funcs(out.into())
            };
            if let Mode::Active { index, .. } = &mut mode {
                let table = self.table_index(*index)?;
                if !types::ref_sub(&self.m.types, ty, table.elem) {
                    return Err(Error::invalid(
                        "type mismatch: element segment does not fit the table",
                    ));
                }
            }
            self.m.elems.push(Elem { ty, items, mode });
        }
        Ok(())
    }

    fn code(&mut self, r: &mut Reader<'_>) -> Result<(), Error> {
        self.code_seen = true;
        let n = r.count(MAX_FUNCS, "functions")?;
        let defined = self.m.funcs.len() - self.m.imported.funcs as usize;
        if n as usize != defined {
            return Err(Error::malformed(
                "function and code section have inconsistent lengths",
            ));
        }
        self.m.code.reserve_exact(defined);
        let elem_types: Vec<RefType> = self.m.elems.iter().map(|e| e.ty).collect();
        for i in 0..defined {
            let size = r.u32()? as usize;
            if size > MAX_BODY_BYTES {
                return Err(Error::limit("function body too large"));
            }
            let body = r.bytes(size)?;
            let ty = self.m.funcs[self.m.imported.funcs as usize + i];
            let mut ctx = self.ctx();
            ctx.elems = &elem_types;
            let code = validate::function(&ctx, ty, body, self.room - self.m.bytes)?;
            self.m.bytes += code.bytes;
            self.m.code.push(code);
        }
        Ok(())
    }

    fn data(&mut self, r: &mut Reader<'_>) -> Result<(), Error> {
        let n = self.count::<Data>(r, MAX_SEGMENTS, "data segments")?;
        self.m.datas.reserve_exact(n as usize);
        if self.data_count.is_some_and(|c| c != n) {
            return Err(Error::malformed(
                "data count and data section have inconsistent lengths",
            ));
        }
        for _ in 0..n {
            let flags = r.u32()?;
            let mode = match flags {
                0 | 2 => {
                    let index = if flags == 2 { r.u32()? } else { 0 };
                    let mem = *self
                        .m
                        .mems
                        .get(index as usize)
                        .ok_or_else(|| Error::invalid("unknown memory"))?;
                    let at = if mem.is64 { ValType::I64 } else { ValType::I32 };
                    let globals = self.m.globals.len();
                    let offset = self.constant(r, at, globals)?;
                    Mode::Active { index, offset }
                }
                1 => Mode::Passive,
                _ => return Err(Error::malformed("malformed data segment kind")),
            };
            let len = r.u32()? as usize;
            let bytes = r.bytes(len)?.into();
            self.m.datas.push(Data { bytes, mode });
        }
        Ok(())
    }
}

impl Module {
    pub fn parse(bytes: &[u8], room: usize) -> Result<Module, Error> {
        let mut r = Reader::new(bytes);
        if r.bytes(4).ok() != Some(b"\0asm".as_slice()) {
            return Err(Error::malformed("magic header not detected"));
        }
        if r.bytes(4).ok() != Some([1u8, 0, 0, 0].as_slice()) {
            return Err(Error::malformed("unknown binary version"));
        }
        let mut b = Builder {
            m: Module {
                types: TypeMap::new(),
                imports: Vec::new(),
                funcs: Vec::new(),
                code: Vec::new(),
                tables: Vec::new(),
                table_inits: Vec::new(),
                mems: Vec::new(),
                globals: Vec::new(),
                global_inits: Vec::new(),
                tags: Vec::new(),
                exports: Vec::new(),
                start: None,
                elems: Vec::new(),
                datas: Vec::new(),
                imported: Counts::default(),
                bytes: 0,
            },
            refs: Vec::new(),
            data_count: None,
            code_seen: false,
            room,
        };
        b.pay(bytes.len())?;
        let mut data_seen = false;
        let mut last_rank = 0;
        while !r.done() {
            let id = r.byte()?;
            let size = r.u32()? as usize;
            let body = r
                .bytes(size)
                .map_err(|_| Error::malformed("length out of bounds"))?;
            let mut s = Reader::new(body);
            if id == 0 {
                s.name()?;
                continue;
            }
            let rank = match id {
                1..=5 => id,
                13 => 6,
                6..=9 => id + 1,
                12 => 11,
                10 => 12,
                11 => 13,
                _ => return Err(Error::malformed("malformed section id")),
            };
            if rank <= last_rank {
                return Err(Error::malformed("unexpected content after last section"));
            }
            last_rank = rank;
            match id {
                1 => b.types(&mut s)?,
                2 => b.imports(&mut s)?,
                3 => b.functions(&mut s)?,
                4 => b.tables(&mut s)?,
                5 => b.memories(&mut s)?,
                13 => b.tag_section(&mut s)?,
                6 => b.globals(&mut s)?,
                7 => b.exports(&mut s)?,
                8 => b.start(&mut s)?,
                9 => b.elems(&mut s)?,
                12 => b.data_count = Some(s.u32()?),
                10 => b.code(&mut s)?,
                _ => {
                    data_seen = true;
                    b.data(&mut s)?;
                }
            }
            if !s.done() {
                return Err(Error::malformed("section size mismatch"));
            }
        }
        if !b.code_seen && b.m.funcs.len() > b.m.imported.funcs as usize {
            return Err(Error::malformed(
                "function and code section have inconsistent lengths",
            ));
        }
        if !data_seen && b.data_count.is_some_and(|c| c != 0) {
            return Err(Error::malformed(
                "data count and data section have inconsistent lengths",
            ));
        }
        Ok(b.m)
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn imports(&self) -> &[Import] {
        &self.imports
    }

    pub fn exports(&self) -> &[Export] {
        &self.exports
    }

    pub fn export(&self, name: &str) -> Option<&Export> {
        self.exports.iter().find(|e| e.name == name)
    }

    pub fn has_export(&self, name: &str) -> bool {
        self.export(name).is_some()
    }

    pub fn has_memory_export(&self, name: &str) -> bool {
        self.export(name)
            .is_some_and(|e| e.kind == ExportKind::Memory)
    }

    pub fn func_export_signature(&self, name: &str) -> Option<(&[ValType], &[ValType])> {
        let e = self.export(name).filter(|e| e.kind == ExportKind::Func)?;
        let f = self.types.func(self.funcs[e.index as usize]).ok()?;
        Some((&f.params, &f.results))
    }
}
