use std::collections::HashMap;

use onetdns_core::{IpNet, NetIndex};
use onetdns_proto::name::parent_canonical_key;
use onetdns_proto::suffix_map::SuffixMap;
use onetdns_proto::Name;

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

#[derive(Debug, Clone)]
pub struct Rule {
    pub action: Action,
    pub clients: Vec<IpNet>,
    pub suffixes: Vec<Name>,
    pub qtypes: Vec<u16>,
    pub window: Option<TimeWindow>,
}

impl Rule {
    pub fn new(action: Action) -> Self {
        Rule {
            action,
            clients: Vec::new(),
            suffixes: Vec::new(),
            qtypes: Vec::new(),
            window: None,
        }
    }
}

struct Checks {
    action: Action,
    clients: Option<NetIndex>,
    qtypes: Vec<u16>,
    window: Option<TimeWindow>,
}

impl Checks {
    fn pass(&self, input: &PolicyInput) -> bool {
        let clients = self.clients.as_ref();
        clients.is_none_or(|nets| nets.contains(&input.client))
            && (self.qtypes.is_empty() || self.qtypes.contains(&input.qtype))
            && self
                .window
                .is_none_or(|window| window.contains(input.local_minute_of_week))
    }
}

struct Node {
    rules: Vec<u32>,
    wider: Option<u32>,
}

#[derive(Default)]
pub struct RuleEngine {
    rules: Vec<Checks>,
    names: Option<SuffixMap<u32>>,
    by_name: Vec<Node>,
    nets: NetIndex,
    by_net: Vec<Node>,
    anywhere: Vec<u32>,
}

impl RuleEngine {
    pub fn new(rules: Vec<Rule>) -> Result<Self, String> {
        let mut engine = RuleEngine::default();
        let mut names: HashMap<Vec<u8>, Vec<u32>> = HashMap::new();
        let mut nets: HashMap<IpNet, Vec<u32>> = HashMap::new();
        for (number, rule) in (0..).zip(rules) {
            for suffix in &rule.suffixes {
                let rules = names.entry(suffix.canonical_key()).or_default();
                rules.push(number);
            }
            let mut clients = (!rule.clients.is_empty()).then(|| NetIndex::new(&rule.clients));
            if rule.suffixes.is_empty() {
                if clients.take().is_none() {
                    engine.anywhere.push(number);
                }
                for net in &rule.clients {
                    nets.entry(*net).or_default().push(number);
                }
            }
            engine.rules.push(Checks {
                action: rule.action,
                clients,
                qtypes: rule.qtypes,
                window: rule.window,
            });
        }
        engine.index_names(names)?;
        engine.index_nets(nets);
        Ok(engine)
    }

    fn index_names(&mut self, names: HashMap<Vec<u8>, Vec<u32>>) -> Result<(), String> {
        if names.is_empty() {
            return Ok(());
        }
        let (keys, rules): (Vec<_>, Vec<_>) = names.into_iter().unzip();
        let index = SuffixMap::new(keys.iter().cloned().zip(0..).collect())
            .map_err(|_| "Too many names in policy rules")?;
        let wider = |key: &Vec<u8>| index.longest(parent_canonical_key(key)?).copied();
        let nodes = keys.iter().zip(rules).map(|(key, rules)| Node {
            rules,
            wider: wider(key),
        });
        self.by_name = nodes.collect();
        self.names = Some(index);
        Ok(())
    }

    fn index_nets(&mut self, nets: HashMap<IpNet, Vec<u32>>) {
        let (keys, rules): (Vec<_>, Vec<_>) = nets.into_iter().unzip();
        let numbers: HashMap<IpNet, u32> = keys.iter().copied().zip(0..).collect();
        let wider = |net: &IpNet| {
            let mut shorter = (0..net.prefix_len()).rev();
            shorter
                .find_map(|prefix| numbers.get(&IpNet::new(net.network(), prefix)?))
                .copied()
        };
        let nodes = keys.iter().zip(rules).map(|(net, rules)| Node {
            rules,
            wider: wider(net),
        });
        self.by_net = nodes.collect();
        self.nets = NetIndex::new(&keys);
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn evaluate(&self, input: &PolicyInput) -> Action {
        let mut first = self.rules.len();
        self.look(&self.anywhere, input, &mut first);
        let qname = input.qname.as_uncompressed_wire();
        let name = self.names.as_ref().and_then(|names| names.longest(qname));
        self.climb(&self.by_name, name.copied(), input, &mut first);
        let net = self.nets.longest(&input.client);
        self.climb(
            &self.by_net,
            net.map(|(_, at)| at as u32),
            input,
            &mut first,
        );
        self.rules
            .get(first)
            .map_or(Action::Continue, |rule| rule.action)
    }

    fn climb(&self, nodes: &[Node], from: Option<u32>, input: &PolicyInput, first: &mut usize) {
        let mut at = from;
        while let Some(node) = at.map(|at| &nodes[at as usize]) {
            self.look(&node.rules, input, first);
            at = node.wider;
        }
    }

    fn look(&self, rules: &[u32], input: &PolicyInput, first: &mut usize) {
        let earlier = rules.iter().map(|number| *number as usize);
        let mut earlier = earlier.take_while(|number| number < first);
        if let Some(number) = earlier.find(|number| self.rules[*number].pass(input)) {
            *first = number;
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/rules.rs"]
mod tests;
