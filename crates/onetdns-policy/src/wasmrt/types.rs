use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use super::Error;

pub type TypeId = u32;

/// Deeper chains are rejected, as other engines do; casts index the chain by depth.
const MAX_SUBTYPE_DEPTH: usize = 63;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ValType {
    I32,
    I64,
    F32,
    F64,
    V128,
    Ref(RefType),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RefType {
    pub nullable: bool,
    pub heap: HeapType,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HeapType {
    Func,
    NoFunc,
    Extern,
    NoExtern,
    Any,
    Eq,
    I31,
    Struct,
    Array,
    None,
    Exn,
    NoExn,
    Def(TypeId),
    /// The n-th type of the group being defined; appears only in the registry's keys.
    Rec(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StorageType {
    I8,
    I16,
    Val(ValType),
}

impl StorageType {
    pub fn unpacked(self) -> ValType {
        match self {
            StorageType::I8 | StorageType::I16 => ValType::I32,
            StorageType::Val(t) => t,
        }
    }

    pub fn is_packed(self) -> bool {
        !matches!(self, StorageType::Val(_))
    }

    pub fn size(self) -> usize {
        match self {
            StorageType::I8 => 1,
            StorageType::I16 => 2,
            StorageType::Val(ValType::I32 | ValType::F32) => 4,
            StorageType::Val(ValType::V128) => 16,
            StorageType::Val(_) => 8,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FieldType {
    pub storage: StorageType,
    pub mutable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FuncType {
    pub params: Box<[ValType]>,
    pub results: Box<[ValType]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum CompType {
    Func(FuncType),
    Struct(Box<[FieldType]>),
    Array(FieldType),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SubType {
    pub is_final: bool,
    pub supertype: Option<HeapType>,
    pub comp: CompType,
}

/// `a <: b` exactly when `a.chain[b.depth()] == b.id`. Types are never freed.
#[derive(Debug)]
pub struct TypeInfo {
    pub id: TypeId,
    pub sub: SubType,
    pub chain: Box<[TypeId]>,
}

impl TypeInfo {
    pub fn depth(&self) -> usize {
        self.chain.len() - 1
    }

    pub fn is_sub_of(&self, other: &TypeInfo) -> bool {
        self.chain.get(other.depth()) == Some(&other.id)
    }

    pub fn func(&self) -> Option<&FuncType> {
        match &self.sub.comp {
            CompType::Func(f) => Some(f),
            _ => None,
        }
    }

    pub fn fields(&self) -> Option<&[FieldType]> {
        match &self.sub.comp {
            CompType::Struct(f) => Some(f),
            _ => None,
        }
    }

    pub fn element(&self) -> Option<FieldType> {
        match &self.sub.comp {
            CompType::Array(f) => Some(*f),
            _ => None,
        }
    }
}

pub trait Types {
    fn get(&self, id: TypeId) -> &TypeInfo;
}

impl ValType {
    pub fn is_num(self) -> bool {
        matches!(
            self,
            ValType::I32 | ValType::I64 | ValType::F32 | ValType::F64
        )
    }

    pub fn is_defaultable(self) -> bool {
        match self {
            ValType::Ref(r) => r.nullable,
            _ => true,
        }
    }

    pub fn funcref() -> Self {
        ValType::Ref(RefType::null(HeapType::Func))
    }
}

impl RefType {
    pub fn null(heap: HeapType) -> Self {
        RefType {
            nullable: true,
            heap,
        }
    }

    pub fn non_null(heap: HeapType) -> Self {
        RefType {
            nullable: false,
            heap,
        }
    }
}

pub fn val_sub(t: &dyn Types, a: ValType, b: ValType) -> bool {
    match (a, b) {
        (ValType::Ref(a), ValType::Ref(b)) => ref_sub(t, a, b),
        _ => a == b,
    }
}

pub fn ref_sub(t: &dyn Types, a: RefType, b: RefType) -> bool {
    (!a.nullable || b.nullable) && heap_sub(t, a.heap, b.heap)
}

pub fn heap_sub(t: &dyn Types, a: HeapType, b: HeapType) -> bool {
    use HeapType::*;
    if a == b {
        return true;
    }
    match (a, b) {
        (Def(x), Def(y)) => t.get(x).is_sub_of(t.get(y)),
        (Def(x), _) => match t.get(x).sub.comp {
            CompType::Func(_) => b == Func,
            CompType::Struct(_) => matches!(b, Struct | Eq | Any),
            CompType::Array(_) => matches!(b, Array | Eq | Any),
        },
        (None, Def(y)) => t.get(y).func().is_none(),
        (NoFunc, Def(y)) => t.get(y).func().is_some(),
        (None, Any | Eq | I31 | Struct | Array) => true,
        (I31 | Struct | Array, Eq | Any) => true,
        (Eq, Any) => true,
        (NoFunc, Func) | (NoExtern, Extern) | (NoExn, Exn) => true,
        _ => false,
    }
}

pub fn top(t: &dyn Types, h: HeapType) -> HeapType {
    use HeapType::*;
    match h {
        Func | NoFunc => Func,
        Extern | NoExtern => Extern,
        Exn | NoExn => Exn,
        Def(x) if t.get(x).func().is_some() => Func,
        _ => Any,
    }
}

fn field_sub(t: &dyn Types, a: FieldType, b: FieldType) -> bool {
    if a.mutable != b.mutable {
        return false;
    }
    match (a.storage, b.storage) {
        (StorageType::Val(x), StorageType::Val(y)) => {
            val_sub(t, x, y) && (!a.mutable || val_sub(t, y, x))
        }
        (x, y) => x == y,
    }
}

fn comp_sub(t: &dyn Types, a: &CompType, b: &CompType) -> bool {
    match (a, b) {
        (CompType::Func(a), CompType::Func(b)) => {
            a.params.len() == b.params.len()
                && a.results.len() == b.results.len()
                && a.params
                    .iter()
                    .zip(&b.params)
                    .all(|(x, y)| val_sub(t, *y, *x))
                && a.results
                    .iter()
                    .zip(&b.results)
                    .all(|(x, y)| val_sub(t, *x, *y))
        }
        (CompType::Struct(a), CompType::Struct(b)) => {
            a.len() >= b.len() && a.iter().zip(b.iter()).all(|(x, y)| field_sub(t, *x, *y))
        }
        (CompType::Array(a), CompType::Array(b)) => field_sub(t, *a, *b),
        _ => false,
    }
}

struct Registry {
    infos: Vec<&'static TypeInfo>,
    groups: HashMap<Box<[SubType]>, TypeId>,
}

fn registry() -> &'static Mutex<Registry> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        Mutex::new(Registry {
            infos: Vec::new(),
            groups: HashMap::new(),
        })
    })
}

struct Pending<'a> {
    infos: &'a [&'static TypeInfo],
    new: &'a [TypeInfo],
}

impl Types for Pending<'_> {
    fn get(&self, id: TypeId) -> &TypeInfo {
        let id = id as usize;
        match id.checked_sub(self.infos.len()) {
            Some(new) => &self.new[new],
            None => self.infos[id],
        }
    }
}

fn resolve_heap(h: HeapType, first: TypeId) -> HeapType {
    match h {
        HeapType::Rec(k) => HeapType::Def(first + k),
        other => other,
    }
}

fn resolve_val(v: ValType, first: TypeId) -> ValType {
    match v {
        ValType::Ref(r) => ValType::Ref(RefType {
            nullable: r.nullable,
            heap: resolve_heap(r.heap, first),
        }),
        other => other,
    }
}

fn resolve_field(f: FieldType, first: TypeId) -> FieldType {
    FieldType {
        storage: match f.storage {
            StorageType::Val(v) => StorageType::Val(resolve_val(v, first)),
            packed => packed,
        },
        mutable: f.mutable,
    }
}

fn resolve(sub: &SubType, first: TypeId) -> SubType {
    let comp = match &sub.comp {
        CompType::Func(f) => CompType::Func(FuncType {
            params: f.params.iter().map(|v| resolve_val(*v, first)).collect(),
            results: f.results.iter().map(|v| resolve_val(*v, first)).collect(),
        }),
        CompType::Struct(fields) => {
            CompType::Struct(fields.iter().map(|f| resolve_field(*f, first)).collect())
        }
        CompType::Array(f) => CompType::Array(resolve_field(*f, first)),
    };
    SubType {
        is_final: sub.is_final,
        supertype: sub.supertype.map(|s| resolve_heap(s, first)),
        comp,
    }
}

pub fn define_group(group: Vec<SubType>) -> Result<Vec<&'static TypeInfo>, String> {
    let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
    let key: Box<[SubType]> = group.into_boxed_slice();
    if let Some(&first) = reg.groups.get(&key) {
        let first = first as usize;
        return Ok(reg.infos[first..first + key.len()].to_vec());
    }
    let first = TypeId::try_from(reg.infos.len()).map_err(|_| "Too many types")?;
    if first.checked_add(key.len() as u32).is_none() {
        return Err("Too many types".into());
    }
    let mut new: Vec<TypeInfo> = Vec::with_capacity(key.len());
    for (k, sub) in key.iter().enumerate() {
        let id = first + k as u32;
        let resolved = resolve(sub, first);
        let chain: Box<[TypeId]> = match resolved.supertype {
            None => Box::new([id]),
            Some(HeapType::Def(s)) => {
                if s >= id {
                    return Err("unknown type: supertype is defined later".into());
                }
                let view = Pending {
                    infos: &reg.infos,
                    new: &new,
                };
                let sup = view.get(s);
                if sup.sub.is_final {
                    return Err("sub type: supertype is final".into());
                }
                if sup.chain.len() >= MAX_SUBTYPE_DEPTH {
                    return Err("sub type: subtyping depth is too large".into());
                }
                sup.chain.iter().copied().chain([id]).collect()
            }
            Some(_) => return Err("unknown type".into()),
        };
        new.push(TypeInfo {
            id,
            sub: resolved,
            chain,
        });
    }
    {
        let view = Pending {
            infos: &reg.infos,
            new: &new,
        };
        for info in &new {
            if let Some(HeapType::Def(s)) = info.sub.supertype {
                if !comp_sub(&view, &info.sub.comp, &view.get(s).sub.comp) {
                    return Err("sub type: type does not match its supertype".into());
                }
            }
        }
    }
    let infos: Vec<&'static TypeInfo> = new
        .into_iter()
        .map(|info| &*Box::leak(Box::new(info)))
        .collect();
    reg.infos.extend(infos.iter().copied());
    reg.groups.insert(key, first);
    Ok(infos)
}

pub fn lookup(id: TypeId) -> &'static TypeInfo {
    let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
    reg.infos[id as usize]
}

pub struct Registered;

impl Types for Registered {
    fn get(&self, id: TypeId) -> &TypeInfo {
        lookup(id)
    }
}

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

pub(crate) struct TypeMap {
    pub by_index: Vec<&'static TypeInfo>,
    by_id: HashMap<TypeId, &'static TypeInfo>,
}

impl TypeMap {
    pub(crate) fn new() -> Self {
        TypeMap {
            by_index: Vec::new(),
            by_id: HashMap::new(),
        }
    }

    pub(crate) fn push(&mut self, info: &'static TypeInfo) {
        self.by_id.entry(info.id).or_insert(info);
        self.by_index.push(info);
    }

    pub(crate) fn len(&self) -> usize {
        self.by_index.len()
    }

    pub(crate) fn info(&self, index: u32) -> Result<&'static TypeInfo, Error> {
        self.by_index
            .get(index as usize)
            .copied()
            .ok_or_else(|| Error::invalid("unknown type"))
    }

    pub(crate) fn def(&self, id: TypeId) -> Option<&'static TypeInfo> {
        self.by_id.get(&id).copied()
    }

    pub(crate) fn heap(&self, index: u32) -> Result<HeapType, Error> {
        Ok(HeapType::Def(self.info(index)?.id))
    }

    pub(crate) fn func(&self, index: u32) -> Result<&'static FuncType, Error> {
        self.info(index)?
            .func()
            .ok_or_else(|| Error::invalid("type mismatch: not a function type"))
    }
}

impl Types for TypeMap {
    fn get(&self, id: TypeId) -> &TypeInfo {
        self.by_id.get(&id).copied().unwrap_or_else(|| lookup(id))
    }
}
