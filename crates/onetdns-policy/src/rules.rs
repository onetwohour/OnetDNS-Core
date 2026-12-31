use std::net::IpAddr;

use crate::{Action, PolicyInput};

#[derive(Debug, Clone, Copy)]
pub struct TimeWindow {
    /// Bit 0 is Sunday; 0 means every day.
    pub days: u8,
    pub start_min: u16,
    pub end_min: u16,
}

impl TimeWindow {
    /// After midnight the window still belongs to the day it opened on.
    fn contains(&self, minute_of_week: u32) -> bool {
        let weekday = ((minute_of_week / 1_440) % 7) as u8;
        let minute = (minute_of_week % 1_440) as u16;
        if self.start_min < self.end_min {
            (self.days == 0 || (self.days & (1 << weekday)) != 0)
                && minute >= self.start_min
                && minute < self.end_min
        } else {
            let previous_weekday = (weekday + 6) % 7;
            (minute >= self.start_min && (self.days == 0 || (self.days & (1 << weekday)) != 0))
                || (minute < self.end_min
                    && (self.days == 0 || (self.days & (1 << previous_weekday)) != 0))
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Cidr {
    base: IpAddr,
    prefix: u8,
}

impl Cidr {
    fn parse(s: &str) -> Option<Cidr> {
        let (ip_s, pfx) = match s.split_once('/') {
            Some((a, b)) => (a, b.parse::<u8>().ok()?),
            None => (s, u8::MAX),
        };
        let base: IpAddr = ip_s.trim().parse().ok()?;
        let max = if base.is_ipv4() { 32 } else { 128 };
        let prefix = if pfx == u8::MAX { max } else { pfx };
        if prefix > max {
            return None;
        }
        Some(Cidr { base, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.base, ip) {
            (IpAddr::V4(b), IpAddr::V4(x)) => mask_match(&b.octets(), &x.octets(), self.prefix),
            (IpAddr::V6(b), IpAddr::V6(x)) => mask_match(&b.octets(), &x.octets(), self.prefix),
            _ => false,
        }
    }
}

fn mask_match(a: &[u8], b: &[u8], prefix: u8) -> bool {
    let full = (prefix / 8) as usize;
    if a[..full] != b[..full] {
        return false;
    }
    let rem = prefix % 8;
    if rem == 0 {
        return true;
    }
    let mask = 0xffu8 << (8 - rem);
    (a[full] & mask) == (b[full] & mask)
}

fn suffix_match(qname: &str, suffix: &str) -> bool {
    let s = suffix.trim_matches('.');
    if s.is_empty() {
        return true;
    }
    qname == s
        || (qname.len() > s.len()
            && qname.ends_with(s)
            && qname.as_bytes()[qname.len() - s.len() - 1] == b'.')
}

#[derive(Debug, Clone)]
pub struct Rule {
    clients: Vec<Cidr>,
    suffixes: Vec<String>,
    qtypes: Vec<u16>,
    window: Option<TimeWindow>,
    action: Action,
}

impl Rule {
    pub fn new(action: Action) -> Self {
        Rule {
            clients: vec![],
            suffixes: vec![],
            qtypes: vec![],
            window: None,
            action,
        }
    }
    pub fn with_clients(mut self, cidrs: &[String]) -> Self {
        self.clients = cidrs.iter().filter_map(|c| Cidr::parse(c)).collect();
        self
    }
    pub fn with_suffixes(mut self, suffixes: &[String]) -> Self {
        self.suffixes = suffixes
            .iter()
            .map(|s| s.trim().trim_matches('.').to_ascii_lowercase())
            .collect();
        self
    }
    pub fn with_qtypes(mut self, qtypes: &[u16]) -> Self {
        self.qtypes = qtypes.to_vec();
        self
    }
    pub fn with_window(mut self, w: TimeWindow) -> Self {
        self.window = Some(w);
        self
    }

    fn matches(&self, input: &PolicyInput) -> bool {
        if !self.clients.is_empty() && !self.clients.iter().any(|c| c.contains(input.client)) {
            return false;
        }
        if !self.suffixes.is_empty() && !self.suffixes.iter().any(|s| suffix_match(input.qname, s))
        {
            return false;
        }
        if !self.qtypes.is_empty() && !self.qtypes.contains(&input.qtype) {
            return false;
        }
        if let Some(w) = &self.window {
            if !w.contains(input.local_minute_of_week) {
                return false;
            }
        }
        true
    }
}

#[derive(Default)]
pub struct RuleEngine {
    rules: Vec<Rule>,
}

impl RuleEngine {
    pub fn new(rules: Vec<Rule>) -> Self {
        RuleEngine { rules }
    }
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
    pub fn evaluate(&self, input: &PolicyInput) -> Action {
        for r in &self.rules {
            if r.matches(input) {
                return r.action;
            }
        }
        Action::Continue
    }
}

#[cfg(test)]
#[path = "../tests/unit/rules.rs"]
mod tests;
