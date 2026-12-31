use std::sync::Arc;

use super::memory::MemInst;
use super::{Extern, Linked, State, Store};
use crate::wasmrt::module::Module;
use crate::wasmrt::value::Value;
use crate::wasmrt::Error;

pub struct Image {
    linked: Linked,
    state: State,
}

pub struct Guest(State);

pub struct Call<'a> {
    image: &'a Image,
    state: &'a mut State,
}

impl Image {
    pub fn new(module: &Arc<Module>, fuel: u64) -> Result<Image, Error> {
        if !module.imports().is_empty() {
            return Err(Error::link("WASM imports are not supported"));
        }
        let mut store = Store::new(fuel);
        store.instantiate(module, &[])?;
        let Store {
            mut linked,
            mut state,
        } = store;
        linked.pages.append(&mut state.pages);
        linked.pages.shrink_to_fit();
        let objects = std::mem::take(&mut state.heap);
        state.settled_mut()?.objects = objects;
        let state = State {
            mems: state.mems,
            globals: state.globals,
            settled: state.settled,
            ..State::default()
        };
        Ok(Image { linked, state })
    }

    pub fn export(&self, name: &str) -> Option<Extern> {
        self.linked.export(0, name)
    }

    pub fn bytes(&self) -> usize {
        self.linked.bytes() + self.state.settled.bytes() + self.state.bytes()
    }

    pub fn guest(&self) -> Guest {
        Guest(self.state.clone())
    }

    pub fn call<'a>(&'a self, guest: &'a mut Guest, fuel: u64) -> Result<Call<'a>, Error> {
        let state = &mut guest.0;
        state.fuel = fuel;
        state.charge_for::<Value>(state.globals.len())?;
        state.charge_for::<MemInst>(state.mems.len())?;
        Ok(Call { image: self, state })
    }
}

impl Guest {
    pub fn bytes(&self) -> usize {
        self.0.bytes()
    }
}

impl Call<'_> {
    pub fn invoke(&mut self, func: u32, args: &[Value]) -> Result<&[Value], Error> {
        self.state.invoke(&self.image.linked, func, args)
    }

    pub fn fuel(&self) -> u64 {
        self.state.fuel
    }

    pub fn read<const N: usize>(&self, memory: u32, addr: u64) -> Result<[u8; N], Error> {
        self.state.read(&self.image.linked, memory as usize, addr)
    }

    pub fn write(&mut self, memory: u32, addr: u64, bytes: &[u8]) -> Result<(), Error> {
        let linked = &self.image.linked;
        self.state.write_from(linked, memory as usize, addr, bytes)
    }
}

impl Drop for Call<'_> {
    fn drop(&mut self) {
        self.state.restore(&self.image.state);
    }
}

impl State {
    fn restore(&mut self, image: &State) {
        self.give_back_pages(image);
        self.globals.copy_from_slice(&image.globals);
        if !Arc::ptr_eq(&self.settled, &image.settled) {
            self.settled = image.settled.clone();
        }
        self.heap.clear();
    }
}
