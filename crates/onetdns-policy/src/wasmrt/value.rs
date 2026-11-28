//! Runtime values.

use super::types::ValType;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Value {
    I32(i32),
    I64(i64),
    /// Bits, so a NaN payload survives every copy.
    F32(u32),
    F64(u64),
    V128(u128),
    Ref(Ref),
}

/// A reference. Store objects are addressed by index into the store's tables of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ref {
    Null,
    Func(u32),
    /// A host value as `externref`.
    Extern(u32),
    /// A host value as `anyref`, after `any.convert_extern`.
    Host(u32),
    I31(u32),
    Struct(u32),
    Array(u32),
    Exn(u32),
    /// An `i31`, struct or array as `externref`, after `extern.convert_any`.
    ExternI31(u32),
    ExternStruct(u32),
    ExternArray(u32),
}

impl Ref {
    pub fn is_null(self) -> bool {
        self == Ref::Null
    }

    pub(crate) fn internalize(self) -> Ref {
        match self {
            Ref::Extern(h) => Ref::Host(h),
            Ref::ExternI31(v) => Ref::I31(v),
            Ref::ExternStruct(s) => Ref::Struct(s),
            Ref::ExternArray(a) => Ref::Array(a),
            other => other,
        }
    }

    pub(crate) fn externalize(self) -> Ref {
        match self {
            Ref::Host(h) => Ref::Extern(h),
            Ref::I31(v) => Ref::ExternI31(v),
            Ref::Struct(s) => Ref::ExternStruct(s),
            Ref::Array(a) => Ref::ExternArray(a),
            other => other,
        }
    }
}

impl Value {
    pub fn default_for(t: ValType) -> Value {
        match t {
            ValType::I32 => Value::I32(0),
            ValType::I64 => Value::I64(0),
            ValType::F32 => Value::F32(0),
            ValType::F64 => Value::F64(0),
            ValType::V128 => Value::V128(0),
            ValType::Ref(_) => Value::Ref(Ref::Null),
        }
    }

    pub fn i32(self) -> i32 {
        match self {
            Value::I32(v) => v,
            other => unreachable!("validated code popped {other:?} for an i32"),
        }
    }

    pub fn i64(self) -> i64 {
        match self {
            Value::I64(v) => v,
            other => unreachable!("validated code popped {other:?} for an i64"),
        }
    }

    pub fn f32(self) -> f32 {
        match self {
            Value::F32(v) => f32::from_bits(v),
            other => unreachable!("validated code popped {other:?} for an f32"),
        }
    }

    pub fn f64(self) -> f64 {
        match self {
            Value::F64(v) => f64::from_bits(v),
            other => unreachable!("validated code popped {other:?} for an f64"),
        }
    }

    pub fn v128(self) -> u128 {
        match self {
            Value::V128(v) => v,
            other => unreachable!("validated code popped {other:?} for a v128"),
        }
    }

    pub fn reference(self) -> Ref {
        match self {
            Value::Ref(r) => r,
            other => unreachable!("validated code popped {other:?} for a reference"),
        }
    }

    /// An address operand of a 32- or 64-bit memory or table, as an unsigned offset.
    pub(crate) fn address(self) -> u64 {
        match self {
            Value::I32(v) => u64::from(v as u32),
            Value::I64(v) => v as u64,
            other => unreachable!("validated code popped {other:?} for an address"),
        }
    }

    pub(crate) fn from_f32(v: f32) -> Value {
        Value::F32(v.to_bits())
    }

    pub(crate) fn from_f64(v: f64) -> Value {
        Value::F64(v.to_bits())
    }
}
