use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::Instant;

use onetdns_core::memory::{settings, Share};
use onetdns_core::snapshot::{slot_count, thread_slot};
use onetdns_core::MutexExt;
use onetdns_proto::labels::write_lower_labels;
use onetdns_proto::Name;

use crate::wasmrt::{Error, ErrorKind, Extern, Guest, Image, Module, ValType, Value};
use crate::{Action, PolicyError, PolicyInput, ResponseInput, ResponseVerdict};

/// About what one TLS handshake costs an event loop, which runs policies too.
const FUEL_LIMIT: u64 = 50_000;

/// A unit of fuel fills at most 64 bytes, and a vector that grows holds three times its contents.
pub(crate) const BYTES_PER_FUEL: usize = 3 * 64;

/// Plugins know the layout only by this number.
const CONTEXT_VERSION: u16 = 1;

const CONTEXT_ADDRESS: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FailureMode {
    Open,
    ClosedBlock,
    #[default]
    ClosedRefuse,
}

impl FailureMode {
    fn action(self) -> Action {
        match self {
            FailureMode::Open => Action::Continue,
            FailureMode::ClosedBlock => Action::Block,
            FailureMode::ClosedRefuse => Action::Refuse,
        }
    }

    pub fn parse(s: &str) -> Result<FailureMode, PolicyError> {
        let mode = match s {
            "closed-block" => FailureMode::ClosedBlock,
            "closed-refuse" => FailureMode::ClosedRefuse,
            "open" => FailureMode::Open,
            other => {
                return Err(PolicyError::Wasm(format!(
                    "Unknown WASM failure mode: {other}"
                )))
            }
        };
        Ok(mode)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PluginMetrics {
    pub eval_total: u64,
    pub error_total: u64,
    pub timeout_total: u64,
    pub block_total: u64,
    pub latency_ns_total: u64,
}

pub struct WasmPolicy {
    image: Image,
    memory: u32,
    alloc: u32,
    evaluate: u32,
    on_response: Option<u32>,
    name: String,
    fail_mode: FailureMode,
    seats: Box<[Seat]>,
    room: Share,
}

#[derive(Debug, Clone, Copy)]
enum Hook {
    Query(u32),
    Response(u32),
}

#[derive(Default)]
#[repr(align(128))]
struct Seat(Mutex<Worker>);

#[derive(Default)]
struct Worker {
    guest: Option<Guest>,
    guest_bytes: usize,
    context: Vec<u8>,
    metrics: PluginMetrics,
}

impl WasmPolicy {
    /// Types are checked at load: a mismatch would trap only in a query.
    pub fn from_wasm(bytes: &[u8]) -> Result<Self, PolicyError> {
        Self::within(bytes, Share::beside(settings().clone(), 0))
    }

    fn within(bytes: &[u8], room: Share) -> Result<Self, PolicyError> {
        let error = |error: Error| PolicyError::Wasm(error.to_string());
        let module = Arc::new(Module::parse(bytes, room.held()).map_err(error)?);
        let fuel = (room.held() - module.bytes()) / BYTES_PER_FUEL;
        let image = Image::new(&module, fuel as u64).map_err(error)?;
        if !room.resize(room.held(), module.bytes() + image.bytes()) {
            return Err(error(Error::limit("module does not fit in memory")));
        }
        let Some(Extern::Memory(memory)) = image.export("memory") else {
            return Err(PolicyError::Wasm(
                "memory export is missing or invalid".into(),
            ));
        };
        let function = |name: &str, params: &[ValType]| match image.export(name) {
            Some(Extern::Func(func))
                if module.func_export_signature(name) == Some((params, &[ValType::I32])) =>
            {
                Ok(func)
            }
            _ => Err(PolicyError::Wasm(format!(
                "WASM function {name} does not match the current ABI"
            ))),
        };
        let hook = [ValType::I32, ValType::I32];
        Ok(WasmPolicy {
            memory,
            alloc: function("alloc", &[ValType::I32])?,
            evaluate: function("evaluate", &hook)?,
            on_response: match module.has_export("on_response") {
                true => Some(function("on_response", &hook)?),
                false => None,
            },
            image,
            name: "wasm".to_string(),
            fail_mode: FailureMode::ClosedRefuse,
            seats: (0..slot_count()).map(|_| Seat::default()).collect(),
            room,
        })
    }

    pub fn has_response_hook(&self) -> bool {
        self.on_response.is_some()
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    pub fn with_failure_mode(mut self, mode: FailureMode) -> Self {
        self.fail_mode = mode;
        self
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn metrics(&self) -> PluginMetrics {
        let mut total = PluginMetrics::default();
        for seat in &self.seats {
            let part = seat.0.lock_recover().metrics;
            total.eval_total += part.eval_total;
            total.error_total += part.error_total;
            total.timeout_total += part.timeout_total;
            total.block_total += part.block_total;
            total.latency_ns_total += part.latency_ns_total;
        }
        total
    }

    pub fn evaluate(&self, input: &PolicyInput) -> Action {
        let mut fuel = FUEL_LIMIT;
        self.decide(Hook::Query(self.evaluate), &mut fuel, |context| {
            write_query(context, input)
        })
    }

    pub fn evaluate_response(
        &self,
        input: &ResponseInput<impl Iterator<Item = IpAddr> + Clone>,
    ) -> ResponseVerdict {
        let Some(on_response) = self.on_response else {
            return ResponseVerdict::Pass;
        };
        let mut fuel = FUEL_LIMIT;
        let mut addrs = input.addrs.clone().peekable();
        loop {
            let action = self.decide(Hook::Response(on_response), &mut fuel, |context| {
                write_response(context, input, &mut addrs);
                Ok(())
            });
            match action {
                Action::Block => return ResponseVerdict::Block,
                Action::Refuse => return ResponseVerdict::Refuse,
                _ if addrs.peek().is_none() => return ResponseVerdict::Pass,
                _ => {}
            }
        }
    }

    fn decide(
        &self,
        hook: Hook,
        fuel: &mut u64,
        write: impl FnOnce(&mut Vec<u8>) -> Result<(), Error>,
    ) -> Action {
        let start = Instant::now();
        let mut worker = self.worker();
        worker.context.clear();
        let decided = write(&mut worker.context).and_then(|()| self.run(&mut worker, hook, fuel));
        self.settle(&mut worker);
        let action = *decided.as_ref().unwrap_or(&self.fail_mode.action());
        let metrics = &mut worker.metrics;
        metrics.eval_total += 1;
        metrics.block_total += u64::from(matches!(action, Action::Block | Action::Refuse));
        metrics.latency_ns_total += start.elapsed().as_nanos() as u64;
        if let Err(error) = decided {
            metrics.error_total += 1;
            metrics.timeout_total += u64::from(error.kind() == ErrorKind::OutOfFuel);
            let sampled = metrics.error_total.is_power_of_two();
            drop(worker);
            if sampled {
                let count = self.metrics().error_total;
                onetdns_core::warn!(event = "policy.wasm_eval_failed", plugin = %self.name, hook = ?hook, count = count, fallback = ?action, %error, "Policy plugin could not decide; applied the failure mode");
            }
        }
        action
    }

    fn settle(&self, worker: &mut Worker) {
        let held = worker.guest.as_ref().map_or(0, Guest::bytes);
        if held == worker.guest_bytes {
            return;
        }
        if self.room.resize(worker.guest_bytes, held) {
            worker.guest_bytes = held;
        } else {
            worker.guest = None;
            self.room.resize(std::mem::take(&mut worker.guest_bytes), 0);
        }
    }

    fn worker(&self) -> MutexGuard<'_, Worker> {
        let own = thread_slot(self.seats.len());
        let free = (0..self.seats.len()).find_map(|step| {
            let seat = &self.seats[(own + step) & (self.seats.len() - 1)];
            match seat.0.try_lock() {
                Ok(worker) => Some(worker),
                Err(TryLockError::Poisoned(worker)) => Some(worker.into_inner()),
                Err(TryLockError::WouldBlock) => None,
            }
        });
        free.unwrap_or_else(|| self.seats[own].0.lock_recover())
    }

    fn run(&self, worker: &mut Worker, hook: Hook, fuel: &mut u64) -> Result<Action, Error> {
        let (Hook::Query(entry) | Hook::Response(entry)) = hook;
        let context = &worker.context;
        let guest = worker.guest.get_or_insert_with(|| self.image.guest());
        let mut call = self.image.call(guest, *fuel)?;
        let len = Value::I32(context.len() as i32);
        let at = call.invoke(self.alloc, &[len])?[0];
        let start = u64::from(at.i32() as u32);
        call.write(self.memory, start, context)?;
        let code = call.invoke(entry, &[at, len])?[0].i32();
        *fuel = call.fuel();
        Ok(match (code, hook) {
            (0, _) => Action::Continue,
            (1, Hook::Query(_)) => Action::Allow,
            (2, _) => Action::Block,
            (3, _) => Action::Refuse,
            (4, Hook::Query(_)) => {
                let address = call.read::<4>(self.memory, start + CONTEXT_ADDRESS)?;
                Action::Rewrite(Ipv4Addr::from(address))
            }
            _ => return Err(Error::trap(format!("Unknown policy return code: {code}"))),
        })
    }
}

fn write_name(context: &mut Vec<u8>, name: &Name) -> u16 {
    struct Text<'a>(&'a mut Vec<u8>);

    impl std::fmt::Write for Text<'_> {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            self.0.extend_from_slice(s.as_bytes());
            Ok(())
        }
    }

    let start = context.len();
    let _ = write_lower_labels(&mut Text(context), name.labels());
    (context.len() - start) as u16
}

fn write_address(context: &mut Vec<u8>, address: IpAddr) {
    let mut bytes = [0; 16];
    match address {
        IpAddr::V4(v4) => bytes[..4].copy_from_slice(&v4.octets()),
        IpAddr::V6(v6) => bytes = v6.octets(),
    }
    context.extend_from_slice(&bytes);
}

fn family(address: IpAddr) -> u8 {
    match address {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 6,
    }
}

fn write_query(context: &mut Vec<u8>, input: &PolicyInput) -> Result<(), Error> {
    let client_id = input.client_id.unwrap_or_default().as_bytes();
    let client_id_len = u16::try_from(client_id.len())
        .map_err(|_| Error::trap("client identifier is too long for the plugin context"))?;
    context.extend_from_slice(&CONTEXT_VERSION.to_le_bytes());
    context.extend_from_slice(&input.qtype.to_le_bytes());
    context.push(input.transport.code());
    context.push(u8::from(input.authenticated));
    context.push(family(input.client));
    context.push(0);
    write_address(context, input.client);
    context.extend_from_slice(&input.unix_time.to_le_bytes());
    let lengths = context.len();
    context.extend_from_slice(&[0; 2]);
    context.extend_from_slice(&client_id_len.to_le_bytes());
    let qname_len = write_name(context, input.qname);
    context[lengths..lengths + 2].copy_from_slice(&qname_len.to_le_bytes());
    context.extend_from_slice(client_id);
    Ok(())
}

fn write_response<A>(
    context: &mut Vec<u8>,
    input: &ResponseInput<A>,
    addrs: &mut impl Iterator<Item = IpAddr>,
) {
    context.extend_from_slice(&CONTEXT_VERSION.to_le_bytes());
    context.extend_from_slice(&input.qtype.to_le_bytes());
    context.extend_from_slice(&input.rcode.to_le_bytes());
    let counts = context.len();
    context.extend_from_slice(&[0; 4]);
    let qname_len = write_name(context, input.qname);
    context[counts + 2..counts + 4].copy_from_slice(&qname_len.to_le_bytes());
    for address in addrs.take(u8::MAX.into()) {
        context[counts] += 1;
        context.push(family(address));
        write_address(context, address);
    }
}

#[cfg(test)]
#[path = "../tests/unit/wasm.rs"]
mod tests;
