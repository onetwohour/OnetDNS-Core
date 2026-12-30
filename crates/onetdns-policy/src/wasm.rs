use std::net::{IpAddr, Ipv4Addr};

use std::sync::atomic::{AtomicU64, Ordering};

use std::sync::{Arc, Mutex};

use crate::wasmrt::{Instance, InstanceState, Module, ValType, Value};
use crate::{Action, PolicyError, PolicyInput, ResponseInput, ResponseVerdict};

/// Instruction budget for one plugin call; without it, a plugin that loops forever holds a worker
/// forever. Running out traps, and the failure mode applies.
const FUEL_LIMIT: u64 = 50_000;

/// Linear memory cap per call; enough for the policy context.
const MEM_LIMIT_BYTES: usize = 2 * 1024 * 1024;

const STATE_POOL_MAX: usize = 4;

/// States whose memory grew past this are dropped instead of pooled; otherwise one large call would
/// keep its memory for the plugin's lifetime.
const STATE_POOL_RETAIN_MEM_MAX: usize = 2 * 1024 * 1024;

/// What a plugin failure does. The default refuses (fail-closed): passing queries the policy could
/// not judge amounts to turning the policy off, so that happens only when the operator picks open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FailureMode {
    /// Pass despite the failure, trading correctness for availability.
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

    fn response_verdict(self) -> ResponseVerdict {
        match self {
            FailureMode::Open => ResponseVerdict::Pass,
            FailureMode::ClosedBlock => ResponseVerdict::Block,
            FailureMode::ClosedRefuse => ResponseVerdict::Refuse,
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

#[derive(Debug, Default)]
pub struct PluginMetrics {
    pub eval_total: AtomicU64,
    pub error_total: AtomicU64,

    /// Calls that ran out of fuel; finds plugins whose budget is too small.
    pub timeout_total: AtomicU64,
    pub block_total: AtomicU64,

    pub latency_us_total: AtomicU64,
}

#[derive(Debug, Clone, Copy)]
pub struct PluginMetricsSnapshot {
    pub eval_total: u64,
    pub error_total: u64,
    /// Calls that ran out of fuel.
    pub timeout_total: u64,
    pub block_total: u64,
    pub latency_us_total: u64,
}

/// One WASM policy plugin. The module is parsed once and instantiated per call; instance states are
/// pooled, so calls do not allocate memory afresh.
pub struct WasmPolicy {
    module: Arc<Module>,
    /// Shown in logs and the dashboard.
    name: String,
    fail_mode: FailureMode,
    metrics: PluginMetrics,
    state_pool: Mutex<Vec<InstanceState>>,
    /// Whether the plugin exports on_response.
    response_hook: bool,
}

impl WasmPolicy {
    /// Parses the module and checks the ABI, including the signatures of the required exports
    /// (memory, alloc, evaluate). Checking names alone would let a mismatched function trap only
    /// when called, mid-query, where it falls to the failure mode; it must be caught at load.
    ///
    /// on_response is optional: checked when present, otherwise the response hook is off.
    pub fn from_wasm(bytes: &[u8]) -> Result<Self, PolicyError> {
        let module = Arc::new(Module::parse(bytes).map_err(|e| PolicyError::Wasm(e.to_string()))?);
        if !module.has_memory_export("memory") {
            return Err(PolicyError::Wasm(
                "memory export is missing or invalid".into(),
            ));
        }
        let require_signature =
            |name: &str, params: &[ValType], results: &[ValType]| -> Result<(), PolicyError> {
                match module.func_export_signature(name) {
                    Some((actual_params, actual_results))
                        if actual_params == params && actual_results == results =>
                    {
                        Ok(())
                    }
                    _ => Err(PolicyError::Wasm(format!(
                        "WASM function {name} does not match the current ABI"
                    ))),
                }
            };
        require_signature("alloc", &[ValType::I32], &[ValType::I32])?;
        require_signature("evaluate", &[ValType::I32, ValType::I32], &[ValType::I32])?;
        let response_hook = module.has_export("on_response");
        if response_hook {
            require_signature(
                "on_response",
                &[ValType::I32, ValType::I32],
                &[ValType::I32],
            )?;
        }
        Instance::instantiate_with(
            &module,
            FUEL_LIMIT,
            MEM_LIMIT_BYTES,
            InstanceState::default(),
        )
        .map_err(PolicyError::Wasm)?;
        Ok(WasmPolicy {
            module,
            name: "wasm".to_string(),
            fail_mode: FailureMode::ClosedRefuse,
            metrics: PluginMetrics::default(),
            state_pool: Mutex::new(Vec::new()),
            response_hook,
        })
    }

    pub fn has_response_hook(&self) -> bool {
        self.response_hook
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

    pub fn metrics(&self) -> PluginMetricsSnapshot {
        PluginMetricsSnapshot {
            eval_total: self.metrics.eval_total.load(Ordering::Relaxed),
            error_total: self.metrics.error_total.load(Ordering::Relaxed),
            timeout_total: self.metrics.timeout_total.load(Ordering::Relaxed),
            block_total: self.metrics.block_total.load(Ordering::Relaxed),
            latency_us_total: self.metrics.latency_us_total.load(Ordering::Relaxed),
        }
    }

    /// Execution errors, traps, and fuel exhaustion all map to the failure mode, so a plugin defect
    /// cannot break query handling.
    pub fn evaluate(&self, input: &PolicyInput) -> Action {
        let start = std::time::Instant::now();
        self.metrics.eval_total.fetch_add(1, Ordering::Relaxed);
        let action = match self.try_eval(input) {
            Ok(a) => a,
            Err(error) => {
                let count = self.metrics.error_total.fetch_add(1, Ordering::Relaxed) + 1;
                let action = self.fail_mode.action();
                if count.is_power_of_two() {
                    onetdns_core::warn!(event = "policy.wasm_eval_failed", plugin = %self.name, count = count, fallback = ?action, %error, "Policy plugin could not evaluate the query; applied the failure mode");
                }
                action
            }
        };
        if matches!(action, Action::Block | Action::Refuse) {
            self.metrics.block_total.fetch_add(1, Ordering::Relaxed);
        }
        self.metrics
            .latency_us_total
            .fetch_add(start.elapsed().as_micros() as u64, Ordering::Relaxed);
        action
    }

    /// A failure with no fuel left counts as budget exhaustion, apart from other traps, so plugins
    /// with too small a budget can be found.
    ///
    /// The instance state goes back to the pool even after a failure: memory is reset when the next
    /// call starts, so nothing leaks between calls.
    fn try_eval(&self, input: &PolicyInput) -> Result<Action, String> {
        let state = {
            let mut pool = self.state_pool.lock().unwrap_or_else(|e| e.into_inner());
            pool.pop().unwrap_or_default()
        };
        let mut inst =
            Instance::instantiate_with(&self.module, FUEL_LIMIT, MEM_LIMIT_BYTES, state)?;
        let result = Self::eval_in(&mut inst, input);
        if result.is_err() && inst.fuel_remaining() == 0 {
            self.metrics.timeout_total.fetch_add(1, Ordering::Relaxed);
        }
        let state = inst.into_state();
        if state.memory_capacity() <= STATE_POOL_RETAIN_MEM_MAX {
            let mut pool = self.state_pool.lock().unwrap_or_else(|e| e.into_inner());
            if pool.len() < STATE_POOL_MAX {
                pool.push(state);
            }
        }
        result
    }

    pub fn evaluate_response(&self, input: &ResponseInput) -> ResponseVerdict {
        if !self.response_hook {
            return ResponseVerdict::Pass;
        }
        let start = std::time::Instant::now();
        self.metrics.eval_total.fetch_add(1, Ordering::Relaxed);
        let verdict = match self.try_eval_response(input) {
            Ok(v) => v,
            Err(error) => {
                let count = self.metrics.error_total.fetch_add(1, Ordering::Relaxed) + 1;
                let verdict = self.fail_mode.response_verdict();
                if count.is_power_of_two() {
                    onetdns_core::warn!(event = "policy.wasm_response_eval_failed", plugin = %self.name, count = count, fallback = ?verdict, %error, "Policy plugin could not evaluate the response; applied the failure mode");
                }
                verdict
            }
        };
        if matches!(verdict, ResponseVerdict::Block | ResponseVerdict::Refuse) {
            self.metrics.block_total.fetch_add(1, Ordering::Relaxed);
        }
        self.metrics
            .latency_us_total
            .fetch_add(start.elapsed().as_micros() as u64, Ordering::Relaxed);
        verdict
    }

    fn try_eval_response(&self, input: &ResponseInput) -> Result<ResponseVerdict, String> {
        let state = {
            let mut pool = self.state_pool.lock().unwrap_or_else(|e| e.into_inner());
            pool.pop().unwrap_or_default()
        };
        let mut inst =
            Instance::instantiate_with(&self.module, FUEL_LIMIT, MEM_LIMIT_BYTES, state)?;
        let result = Self::eval_response_in(&mut inst, input);
        if result.is_err() && inst.fuel_remaining() == 0 {
            self.metrics.timeout_total.fetch_add(1, Ordering::Relaxed);
        }
        let state = inst.into_state();
        if state.memory_capacity() <= STATE_POOL_RETAIN_MEM_MAX {
            let mut pool = self.state_pool.lock().unwrap_or_else(|e| e.into_inner());
            if pool.len() < STATE_POOL_MAX {
                pool.push(state);
            }
        }
        result
    }

    /// Bounds the response context size.
    const RESP_CTX_MAX_ADDRS: usize = 16;

    /// Serializes the response context in the guest ABI layout, all little-endian. The name and
    /// address list are cut at their caps; without them, one huge response would push that much
    /// context into guest memory.
    fn encode_response_context(input: &ResponseInput) -> Vec<u8> {
        let qname = input.qname.as_bytes();
        let qname = &qname[..qname.len().min(255)];
        let addrs = &input.addrs[..input.addrs.len().min(Self::RESP_CTX_MAX_ADDRS)];
        let mut ctx = Vec::with_capacity(10 + qname.len() + addrs.len() * 17);
        ctx.extend_from_slice(&1u16.to_le_bytes());
        ctx.extend_from_slice(&input.qtype.to_le_bytes());
        ctx.extend_from_slice(&input.rcode.to_le_bytes());
        ctx.push(addrs.len() as u8);
        ctx.push(0);
        ctx.extend_from_slice(&(qname.len() as u16).to_le_bytes());
        ctx.extend_from_slice(qname);
        for addr in addrs {
            let mut bytes = [0u8; 16];
            let family: u8 = match addr {
                IpAddr::V4(a) => {
                    bytes[..4].copy_from_slice(&a.octets());
                    4
                }
                IpAddr::V6(a) => {
                    bytes.copy_from_slice(&a.octets());
                    6
                }
            };
            ctx.push(family);
            ctx.extend_from_slice(&bytes);
        }
        ctx
    }

    /// Memory for the context must come from the guest's alloc; writing anywhere else would
    /// overwrite memory the guest is using. An unknown return code is an error, so the failure mode
    /// applies.
    fn eval_response_in(
        inst: &mut Instance,
        input: &ResponseInput,
    ) -> Result<ResponseVerdict, String> {
        let ctx = Self::encode_response_context(input);
        let ptr = match inst
            .call_export("alloc", vec![Value::I32(ctx.len() as i32)])?
            .first()
        {
            Some(Value::I32(v)) => *v,
            _ => return Err("alloc must return i32".into()),
        };
        inst.write_mem(ptr as usize, &ctx)?;
        let code = match inst
            .call_export(
                "on_response",
                vec![Value::I32(ptr), Value::I32(ctx.len() as i32)],
            )?
            .first()
        {
            Some(Value::I32(v)) => *v,
            _ => return Err("on_response must return i32".into()),
        };
        match code {
            0 => Ok(ResponseVerdict::Pass),
            2 => Ok(ResponseVerdict::Block),
            3 => Ok(ResponseVerdict::Refuse),
            other => Err(format!("Unknown response verdict code: {other}")),
        }
    }

    /// Query context ABI version. Bump it with any layout change: there is no negotiation, so this
    /// is the only way a guest knows whether it understands the context.
    const CTX_VERSION: u16 = 1;

    /// Offset of the client address in the context.
    const CTX_ADDR: usize = 8;

    /// Fixed header length before the variable-length tail.
    const CTX_HEADER_LEN: usize = 36;

    /// Serializes the query context in the guest ABI layout: a little-endian fixed header, then the
    /// name and client ID, each cut at 255 octets.
    fn encode_context(input: &PolicyInput) -> Vec<u8> {
        let qname = input.qname.as_bytes();
        let qname = &qname[..qname.len().min(255)];
        let client_id = input.client_id.map(str::as_bytes).unwrap_or_default();
        let client_id = &client_id[..client_id.len().min(255)];
        let mut ctx = Vec::with_capacity(Self::CTX_HEADER_LEN + qname.len() + client_id.len());
        ctx.extend_from_slice(&Self::CTX_VERSION.to_le_bytes());
        ctx.extend_from_slice(&input.qtype.to_le_bytes());
        ctx.push(input.transport.code());
        ctx.push(u8::from(input.authenticated));
        let mut addr = [0u8; 16];
        let family: u8 = match input.client {
            IpAddr::V4(a) => {
                addr[..4].copy_from_slice(&a.octets());
                4
            }
            IpAddr::V6(a) => {
                addr.copy_from_slice(&a.octets());
                6
            }
        };
        ctx.push(family);
        ctx.push(0);
        ctx.extend_from_slice(&addr);
        ctx.extend_from_slice(&input.unix_time.to_le_bytes());
        ctx.extend_from_slice(&(qname.len() as u16).to_le_bytes());
        ctx.extend_from_slice(&(client_id.len() as u16).to_le_bytes());
        ctx.extend_from_slice(qname);
        ctx.extend_from_slice(client_id);
        ctx
    }

    /// A rewrite (code 4) passes its address by overwriting the client address field in the
    /// context, since one return value cannot carry an address.
    fn eval_in(inst: &mut Instance, input: &PolicyInput) -> Result<Action, String> {
        let call_i32 = |inst: &mut Instance, name: &str, args: Vec<Value>| -> Result<i32, String> {
            match inst.call_export(name, args)?.first() {
                Some(Value::I32(v)) => Ok(*v),
                _ => Err(format!("{name} must return i32")),
            }
        };

        let ctx = Self::encode_context(input);
        let ptr = call_i32(inst, "alloc", vec![Value::I32(ctx.len() as i32)])?;
        inst.write_mem(ptr as usize, &ctx)?;
        let code = call_i32(
            inst,
            "evaluate",
            vec![Value::I32(ptr), Value::I32(ctx.len() as i32)],
        )?;

        if code == 4 {
            let ip = inst.read_mem(ptr as usize + Self::CTX_ADDR, 4)?;
            return Ok(Action::Rewrite(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])));
        }
        Action::from_code(code)
    }
}

#[cfg(test)]
#[path = "../tests/unit/wasm.rs"]
mod tests;
