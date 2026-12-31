use std::net::{IpAddr, Ipv4Addr};

use onetdns_proto::Name;

mod rules;
#[cfg(test)]
#[path = "../tests/unit/testing.rs"]
mod testing;
mod wasm;
pub mod wasmrt;

pub use rules::{Rule, RuleEngine, TimeWindow};
pub use wasm::{FailureMode, PluginMetrics, WasmPolicy};

/// Plugins read these numbers, so they never change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QueryTransport {
    #[default]
    Do53Udp,
    Do53Tcp,
    Dot,
    Doh,
    Doh3,
    Doq,
    DnsCrypt,
}

impl QueryTransport {
    pub fn code(self) -> u8 {
        match self {
            QueryTransport::Do53Udp => 0,
            QueryTransport::Do53Tcp => 1,
            QueryTransport::Dot => 2,
            QueryTransport::Doh => 3,
            QueryTransport::Doh3 => 4,
            QueryTransport::Doq => 5,
            QueryTransport::DnsCrypt => 6,
        }
    }
}

pub struct PolicyInput<'a> {
    pub client: IpAddr,

    pub qname: &'a Name,
    pub qtype: u16,

    pub unix_time: u64,

    pub local_minute_of_week: u32,

    pub transport: QueryTransport,
    pub client_id: Option<&'a str>,
    pub authenticated: bool,
}

pub struct ResponseInput<'a, A> {
    pub qname: &'a Name,
    pub qtype: u16,
    pub rcode: u16,
    pub addrs: A,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseVerdict {
    Pass,
    Block,
    Refuse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Continue,

    Allow,

    Block,

    Refuse,

    Rewrite(Ipv4Addr),
}

#[derive(Debug)]
pub enum PolicyError {
    Wasm(String),
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::Wasm(s) => write!(f, "WASM policy error: {s}"),
        }
    }
}
impl std::error::Error for PolicyError {}

#[derive(Default)]
pub struct PolicyEngine {
    rules: RuleEngine,
    plugins: Vec<WasmPolicy>,
}

impl PolicyEngine {
    pub fn new(rules: RuleEngine, plugins: Vec<WasmPolicy>) -> Self {
        PolicyEngine { rules, plugins }
    }

    pub fn plugin_count(&self) -> usize {
        self.plugins.len()
    }

    pub fn plugin_metrics(&self) -> Vec<(String, PluginMetrics)> {
        self.plugins
            .iter()
            .map(|p| (p.name().to_string(), p.metrics()))
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.plugins.is_empty()
    }

    pub fn evaluate(&self, input: &PolicyInput) -> Action {
        let mut allow = false;
        match self.rules.evaluate(input) {
            Action::Continue => {}
            Action::Allow => allow = true,
            terminal => return terminal,
        }
        for p in &self.plugins {
            match p.evaluate(input) {
                Action::Continue => {}
                Action::Allow => allow = true,
                terminal => return terminal,
            }
        }
        if allow {
            Action::Allow
        } else {
            Action::Continue
        }
    }

    pub fn has_response_hook(&self) -> bool {
        self.plugins.iter().any(WasmPolicy::has_response_hook)
    }

    pub fn evaluate_response(
        &self,
        input: &ResponseInput<impl Iterator<Item = IpAddr> + Clone>,
    ) -> ResponseVerdict {
        for p in &self.plugins {
            match p.evaluate_response(input) {
                ResponseVerdict::Pass => {}
                terminal => return terminal,
            }
        }
        ResponseVerdict::Pass
    }
}
