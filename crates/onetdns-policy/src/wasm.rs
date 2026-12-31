use std::net::{IpAddr, Ipv4Addr};

use std::sync::atomic::{AtomicU64, Ordering};

use std::sync::{Arc, Mutex};

use crate::wasmrt::{Instance, InstanceState, Module, ValType, Value};
use crate::{Action, PolicyError, PolicyInput, ResponseInput, ResponseVerdict};

const FUEL_LIMIT: u64 = 50_000;

const MEM_LIMIT_BYTES: usize = 2 * 1024 * 1024;

const STATE_POOL_MAX: usize = 4;

const STATE_POOL_RETAIN_MEM_MAX: usize = 2 * 1024 * 1024;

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

    pub timeout_total: AtomicU64,
    pub block_total: AtomicU64,

    pub latency_us_total: AtomicU64,
}

#[derive(Debug, Clone, Copy)]
pub struct PluginMetricsSnapshot {
    pub eval_total: u64,
    pub error_total: u64,
    pub timeout_total: u64,
    pub block_total: u64,
    pub latency_us_total: u64,
}

pub struct WasmPolicy {
    module: Arc<Module>,
    name: String,
    fail_mode: FailureMode,
    metrics: PluginMetrics,
    state_pool: Mutex<Vec<InstanceState>>,
    response_hook: bool,
}

impl WasmPolicy {
    /// Types are checked at load: a mismatch would trap only in a query.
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

    const RESP_CTX_MAX_ADDRS: usize = 16;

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

    /// Plugins know the layout only by this number.
    const CTX_VERSION: u16 = 1;

    const CTX_ADDR: usize = 8;

    const CTX_HEADER_LEN: usize = 36;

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

    /// One return value cannot carry an address, so a rewrite puts it in the context.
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
