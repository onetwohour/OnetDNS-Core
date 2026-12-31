use super::types::{HeapType, TypeInfo, ValType};

/// `keep` values on top survive; the stack below is cut to `height` above the frame base.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Target {
    pub pc: u32,
    pub keep: u32,
    pub height: u32,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Cast {
    pub nullable: bool,
    pub heap: HeapType,
    pub def: Option<&'static TypeInfo>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Extend {
    None,
    Signed,
    Unsigned,
}

#[derive(Clone, Debug)]
pub(crate) enum Op {
    Unreachable,
    Br(Target),
    BrIf(Target),
    BrTable {
        first: u32,
        last: u32,
    },
    BrOnNull(Target),
    BrOnNonNull(Target),
    BrOnCast(Box<(Target, Cast)>),
    BrOnCastFail(Box<(Target, Cast)>),
    If(u32),
    Jump(u32),
    Return,
    Call(u32),
    CallIndirect {
        ty: u32,
        table: u32,
    },
    CallRef,
    ReturnCall(u32),
    ReturnCallIndirect {
        ty: u32,
        table: u32,
    },
    ReturnCallRef,
    Throw(u32),
    ThrowRef,
    Drop,
    Select,
    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    GlobalGet(u32),
    GlobalSet(u32),
    TableGet(u32),
    TableSet(u32),
    TableSize(u32),
    TableGrow(u32),
    TableFill(u32),
    TableCopy {
        dst: u32,
        src: u32,
    },
    TableInit {
        elem: u32,
        table: u32,
    },
    ElemDrop(u32),
    /// `op` is the load or store opcode, or 0xfd00 plus the SIMD opcode.
    Load {
        op: u16,
        mem: u32,
        offset: u64,
    },
    Store {
        op: u16,
        mem: u32,
        offset: u64,
    },
    LoadLane {
        op: u16,
        mem: u32,
        offset: u64,
        lane: u8,
    },
    StoreLane {
        op: u16,
        mem: u32,
        offset: u64,
        lane: u8,
    },
    MemorySize(u32),
    MemoryGrow(u32),
    MemoryInit {
        data: u32,
        mem: u32,
    },
    DataDrop(u32),
    MemoryCopy {
        dst: u32,
        src: u32,
    },
    MemoryFill(u32),
    I32(i32),
    I64(i64),
    F32(u32),
    F64(u64),
    V128(Box<u128>),
    /// The opcode, or 0xfc00 plus the saturating conversion's.
    Num(u16),
    Simd(u16),
    SimdLane(u16, u8),
    Shuffle(Box<[u8; 16]>),
    RefNull,
    RefIsNull,
    RefFunc(u32),
    RefEq,
    RefAsNonNull,
    RefTest(Box<Cast>),
    RefCast(Box<Cast>),
    RefI31,
    I31Get(Extend),
    AnyConvertExtern,
    ExternConvertAny,
    StructNew(u32),
    StructNewDefault(u32),
    StructGet {
        ty: u32,
        field: u32,
        ext: Extend,
    },
    StructSet {
        ty: u32,
        field: u32,
    },
    ArrayNew(u32),
    ArrayNewDefault(u32),
    ArrayNewFixed {
        ty: u32,
        len: u32,
    },
    ArrayNewData {
        ty: u32,
        data: u32,
    },
    ArrayNewElem {
        ty: u32,
        elem: u32,
    },
    ArrayGet(Extend),
    ArraySet,
    ArrayLen,
    ArrayFill,
    ArrayCopy,
    ArrayInitData(u32),
    ArrayInitElem(u32),
}

impl Op {
    pub fn bytes(&self) -> usize {
        let boxed = match self {
            Op::BrTable { first, last } => (last - first + 1) as usize * size_of::<Target>(),
            Op::BrOnCast(to) | Op::BrOnCastFail(to) => size_of_val(&**to),
            Op::RefTest(cast) | Op::RefCast(cast) => size_of_val(&**cast),
            Op::V128(v) => size_of_val(&**v),
            Op::Shuffle(lanes) => size_of_val(&**lanes),
            _ => 0,
        };
        size_of_val(self) + boxed
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum CatchKind {
    Tag(u32),
    TagRef(u32),
    All,
    AllRef,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Catch {
    pub kind: CatchKind,
    pub target: Target,
}

/// In the order they begin, so the last that contains a pc is the innermost.
#[derive(Clone, Debug)]
pub(crate) struct TryRegion {
    pub start: u32,
    pub end: u32,
    pub catches: Box<[Catch]>,
}

#[derive(Debug)]
pub(crate) struct Code {
    pub locals: Box<[(u32, ValType)]>,
    pub ops: Box<[Op]>,
    pub targets: Box<[Target]>,
    pub regions: Box<[TryRegion]>,
    pub bytes: usize,
}
