mod exec;
mod module;
mod num;
mod op;
mod reader;
mod simd;
#[cfg(test)]
#[path = "../../tests/unit/wasmrt/mod.rs"]
mod tests;
mod type_codes;
mod types;
mod validate;
mod value;

use std::fmt;

pub use exec::{Call, Extern, Guest, HostFunc, Image, Store};
pub use module::{Export, ExportKind, Import, ImportKind, Module};
pub use types::{FuncType, GlobalType, HeapType, MemType, RefType, TableType, ValType};
pub use value::{Ref, Value};

pub fn func_type(params: &[ValType], results: &[ValType]) -> &'static types::TypeInfo {
    types::define_group(vec![types::SubType {
        is_final: true,
        supertype: None,
        comp: types::CompType::Func(FuncType {
            params: params.into(),
            results: results.into(),
        }),
    }])
    .expect("a function type without supertypes is valid")[0]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Malformed,
    Invalid,
    Limit,
    Link,
    Trap,
    Exception,
    OutOfFuel,
}

#[derive(Clone, Debug)]
pub struct Error {
    kind: ErrorKind,
    message: String,
}

impl Error {
    fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Error {
            kind,
            message: message.into(),
        }
    }

    pub(crate) fn malformed(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Malformed, message)
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Invalid, message)
    }

    pub(crate) fn limit(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Limit, message)
    }

    pub(crate) fn link(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Link, message)
    }

    pub fn trap(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Trap, message)
    }

    pub(crate) fn exception() -> Self {
        Self::new(ErrorKind::Exception, "uncaught exception")
    }

    pub(crate) fn out_of_fuel() -> Self {
        Self::new(ErrorKind::OutOfFuel, "WASM fuel exhausted")
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}
