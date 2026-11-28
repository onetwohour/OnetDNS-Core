//! Validated code, translated so the interpreter needs no control stack: every branch carries its
//! target and the stack height it cuts back to, and exception handlers are static code ranges.

use super::types::{HeapType, ValType};

/// Where a branch goes. The values on top, `keep` of them, survive; below them the stack is cut to
/// `height` slots above the frame base, locals included.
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
}

/// How a packed field or element widens to i32.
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
    /// The last target is the default.
    BrTable(Box<[Target]>),
    BrOnNull(Target),
    BrOnNonNull(Target),
    BrOnCast(Target, Cast),
    BrOnCastFail(Target, Cast),
    /// Jumps to the pc when the condition is zero.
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
    Const(ConstValue),
    /// A numeric instruction: its opcode, or 0xfc00 plus the saturating conversion's.
    Num(u16),
    /// A SIMD instruction without immediates, by opcode.
    Simd(u16),
    SimdLane(u16, u8),
    Shuffle(Box<[u8; 16]>),
    RefNull,
    RefIsNull,
    RefFunc(u32),
    RefEq,
    RefAsNonNull,
    RefTest(Cast),
    RefCast(Cast),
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

#[derive(Clone, Copy, Debug)]
pub(crate) enum ConstValue {
    I32(i32),
    I64(i64),
    F32(u32),
    F64(u64),
    V128(u128),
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

/// The ops in `start..end` are inside a `try_table`. Regions are listed in the order their
/// `try_table` begins, so the innermost one around a pc is the last one that contains it.
#[derive(Clone, Debug)]
pub(crate) struct TryRegion {
    pub start: u32,
    pub end: u32,
    pub catches: Box<[Catch]>,
}

/// A validated function body or constant expression.
#[derive(Debug)]
pub(crate) struct Code {
    /// Locals after the parameters.
    pub locals: Box<[ValType]>,
    pub ops: Box<[Op]>,
    pub regions: Box<[TryRegion]>,
    /// The most operand slots the body uses at once, so a call checks the stack limit once.
    pub max_height: u32,
}
