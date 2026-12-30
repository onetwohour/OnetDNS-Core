//! A WebAssembly 3.0 interpreter: decoding, validation, and execution in a store that the policy
//! plugin layer creates afresh for every call.

mod exec;
mod module;
mod num;
mod op;
mod reader;
mod simd;
#[cfg(test)]
#[path = "../../tests/unit/wasmrt/mod.rs"]
mod tests;
mod types;
mod validate;
mod value;

use std::fmt;
use std::sync::Arc;

pub use exec::{Extern, HostFunc, Limits, Store};
pub use module::{Export, ExportKind, GlobalType, Import, ImportKind, MemType, Module, TableType};
pub use types::{FuncType, HeapType, RefType, ValType};
pub use value::{Ref, Value};

/// Defines a function type for a host function.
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
    /// The bytes are not a module.
    Malformed,
    /// The module does not validate.
    Invalid,
    /// The module or a call exceeds an implementation or configured limit.
    Limit,
    /// The imports do not satisfy the module.
    Link,
    Trap,
    /// The call stack or value stack ran out.
    Exhausted,
    /// An exception reached the caller uncaught.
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

    pub(crate) fn exhausted() -> Self {
        Self::new(ErrorKind::Exhausted, "call stack exhausted")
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

/// Limits for one policy call: no host access, and everything the guest allocates counted
/// against the same memory budget.
fn policy_limits(fuel: u64, mem_limit: usize) -> Limits {
    Limits {
        fuel,
        memory_bytes: mem_limit as u64,
        table_elems: 65_536,
        gc_bytes: mem_limit as u64,
        call_depth: 1_000,
        stack_slots: 65_536,
    }
}

/// A store kept between policy calls, so a call reuses the buffers of the last.
#[derive(Default)]
pub struct InstanceState {
    store: Option<Store>,
}

impl InstanceState {
    pub fn memory_capacity(&self) -> usize {
        self.store.as_ref().map_or(0, Store::memory_capacity)
    }
}

/// One policy module instantiated in its own store.
pub struct Instance {
    store: Store,
    instance: u32,
}

impl Instance {
    pub fn instantiate(
        module: &Arc<Module>,
        fuel: u64,
        mem_limit: usize,
    ) -> Result<Instance, String> {
        Self::instantiate_with(module, fuel, mem_limit, InstanceState::default())
    }

    pub fn instantiate_with(
        module: &Arc<Module>,
        fuel: u64,
        mem_limit: usize,
        state: InstanceState,
    ) -> Result<Instance, String> {
        if !module.imports().is_empty() {
            return Err("WASM imports are not supported".into());
        }
        let limits = policy_limits(fuel, mem_limit);
        let mut store = match state.store {
            Some(mut store) => {
                store.reset(limits);
                store
            }
            None => Store::new(limits),
        };
        let instance = store.instantiate(module, &[]).map_err(|e| e.to_string())?;
        Ok(Instance { store, instance })
    }

    pub fn call_export(&mut self, name: &str, args: Vec<Value>) -> Result<Vec<Value>, String> {
        let Some(Extern::Func(f)) = self.store.export(self.instance, name) else {
            return Err(format!("WASM export {name} is not a function"));
        };
        self.store.invoke(f, &args).map_err(|e| e.to_string())
    }

    fn memory(&self) -> Result<u32, String> {
        self.store
            .instance_memory(self.instance, 0)
            .ok_or_else(|| "WASM module has no memory".to_string())
    }

    pub fn write_mem(&mut self, addr: usize, bytes: &[u8]) -> Result<(), String> {
        let m = self.memory()?;
        let mem = self.store.memory_mut(m);
        let end = addr
            .checked_add(bytes.len())
            .filter(|end| *end <= mem.len())
            .ok_or("WASM memory write out of bounds")?;
        mem[addr..end].copy_from_slice(bytes);
        Ok(())
    }

    pub fn read_mem(&self, addr: usize, len: usize) -> Result<Vec<u8>, String> {
        let m = self.memory()?;
        let mem = self.store.memory(m);
        let end = addr
            .checked_add(len)
            .filter(|end| *end <= mem.len())
            .ok_or("WASM memory read out of bounds")?;
        Ok(mem[addr..end].to_vec())
    }

    pub fn fuel_remaining(&self) -> u64 {
        self.store.fuel_remaining()
    }

    pub fn into_state(self) -> InstanceState {
        InstanceState {
            store: Some(self.store),
        }
    }
}
