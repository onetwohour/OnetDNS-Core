mod automaton;
mod parse;

use onetdns_core::memory;

use automaton::Automaton;
use parse::{Program, CODE_BYTES};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Regex error: {}", self.0)
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
struct ByteSet([u64; 4]);

impl ByteSet {
    const ALL: Self = Self([u64::MAX; 4]);

    fn of(ranges: &[(u8, u8)]) -> Self {
        let mut set = Self::default();
        for &(low, high) in ranges {
            set.insert(low, high);
        }
        set
    }

    fn insert(&mut self, low: u8, high: u8) {
        for byte in low..=high {
            self.0[usize::from(byte >> 6)] |= 1 << (byte & 63);
        }
    }

    fn contains(&self, byte: u8) -> bool {
        self.0[usize::from(byte >> 6)] >> (byte & 63) & 1 == 1
    }

    fn union(&mut self, other: &Self) {
        for (word, more) in self.0.iter_mut().zip(other.0) {
            *word |= more;
        }
    }

    fn complement(&mut self) {
        for word in &mut self.0 {
            *word = !*word;
        }
    }
}

struct Rule {
    number: u32,
    code: std::ops::Range<usize>,
    share: usize,
    hint: Option<u32>,
}

const WORK_PER_BYTE: usize = 4096;
const SPARE_WORK: usize = 1 << 26;

/// With its hint and without, a rule may be built alone and then joined to others.
const BUILDS_KEPT: usize = 4;

struct Shares {
    spare: usize,
    shrink: usize,
}

impl Shares {
    fn new(patterns: &[(&str, u32)], memory: usize) -> Self {
        let whole = patterns.iter().fold(SPARE_WORK, |sum, &(pattern, _)| {
            sum.saturating_add(Self::earned(pattern))
        });
        Self {
            spare: SPARE_WORK / patterns.len().max(1),
            shrink: whole.div_ceil((memory / BUILDS_KEPT).max(1)),
        }
    }

    fn earned(pattern: &str) -> usize {
        WORK_PER_BYTE.saturating_mul(pattern.len())
    }

    fn of(&self, pattern: &str) -> usize {
        self.spare.saturating_add(Self::earned(pattern)) / self.shrink
    }
}

/// Walking this many over the longest name costs about what one TLS handshake does.
const MAX_WALKS: usize = 96;

#[derive(Debug, Default)]
pub struct RegexSet {
    always: Box<[Automaton]>,
    hinted: Box<[Automaton]>,
    first_hint: u32,
}

impl RegexSet {
    pub fn new(
        mut patterns: Vec<(&str, u32)>,
        memory: usize,
        mut refused: impl FnMut(&str, u32, Error),
    ) -> Self {
        patterns.sort_unstable();
        let shares = Shares::new(&patterns, memory);
        let first_hint = patterns.iter().map(|&(_, number)| number + 1).max();
        let first_hint = first_hint.unwrap_or(0);
        let mut program = Program::default();
        let [mut light, mut heavy, mut hinted] = <[Vec<Rule>; 3]>::default();
        for &(pattern, number) in &patterns {
            let share = shares.of(pattern);
            let max_code = share / CODE_BYTES;
            let rule = program.add(pattern, number, max_code).map(|code| Rule {
                number,
                code,
                share,
                hint: None,
            });
            let placed = rule.and_then(|mut rule| {
                if forgets(&program, &rule)? {
                    light.push(rule);
                    return Ok(());
                }
                rule.hint = Some(0);
                let part_forgets = forgets(&program, &rule).unwrap_or(false);
                rule.hint = None;
                if part_forgets {
                    &mut hinted
                } else {
                    &mut heavy
                }
                .push(rule);
                Ok(())
            });
            if let Err(error) = placed {
                refused(pattern, number, error);
            }
        }
        let mut hinted_walks = join(&program, &hinted, 1);
        let mut unhinted = hinted.into_iter();
        for (hint, (_, numbers)) in (first_hint..).zip(&hinted_walks) {
            light.extend(unhinted.by_ref().take(numbers.len()).map(|rule| Rule {
                hint: Some(hint),
                ..rule
            }));
        }
        let mut always = join(&program, &light, light.len());
        always.extend(join(&program, &heavy, 1));
        let mut over = always.split_off(always.len().min(MAX_WALKS));
        over.extend(hinted_walks.split_off(hinted_walks.len().min(MAX_WALKS - always.len())));
        let mut left_out: Vec<u32> = over.into_iter().flat_map(|(_, numbers)| numbers).collect();
        left_out.sort_unstable();
        for (pattern, number) in patterns {
            if left_out.binary_search(&number).is_ok() {
                let error = Error("Too many regexes that cannot share an automaton".into());
                refused(pattern, number, error);
            }
        }
        Self {
            first_hint,
            always: always.into_iter().map(|(automaton, _)| automaton).collect(),
            hinted: hinted_walks
                .into_iter()
                .map(|(automaton, _)| automaton)
                .collect(),
        }
    }

    pub fn check(pattern: &str) -> Result<(), Error> {
        let mut found = Ok(());
        let memory = memory::settings().limit();
        Self::new(vec![(pattern, 0)], memory, |_, _, error| found = Err(error));
        found
    }

    pub fn held(&self) -> usize {
        let automata = self.always.iter().chain(&self.hinted);
        automata.map(Automaton::held).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.always.is_empty()
    }

    pub fn matches(&self, text: &str) -> Vec<u32> {
        let mut found = Vec::new();
        let mut due = 0u128;
        for automaton in &self.always {
            automaton.scan(text.as_bytes(), |reports| {
                let rules = reports.partition_point(|&number| number < self.first_hint);
                let (rules, hints) = reports.split_at(rules);
                add(rules, &mut found);
                let hints = hints.iter().map(|hint| hint - self.first_hint);
                for hint in hints.take_while(|&hint| hint < self.hinted.len() as u32) {
                    due |= 1 << hint;
                }
            });
        }
        while due != 0 {
            let automaton = &self.hinted[due.trailing_zeros() as usize];
            automaton.scan(text.as_bytes(), |rules| add(rules, &mut found));
            due &= due - 1;
        }
        found.sort_unstable();
        found.dedup();
        found
    }
}

fn add(rules: &[u32], found: &mut Vec<u32>) {
    if !found.ends_with(rules) {
        found.extend_from_slice(rules);
    }
}

fn forgets(program: &Program, rule: &Rule) -> Result<bool, Error> {
    let mut work = rule.share;
    let automaton = Automaton::build(program, std::slice::from_ref(rule), usize::MAX, &mut work);
    match automaton {
        Some(automaton) => Ok(automaton.forgets()),
        None => Err(Error("Regex needs too many states".into())),
    }
}

fn join(program: &Program, rules: &[Rule], mut size: usize) -> Vec<(Automaton, Vec<u32>)> {
    let mut joined = Vec::new();
    let mut work = rules.iter().map(|rule| rule.share).sum();
    let mut rest = rules;
    let mut fits = None;
    while !rest.is_empty() {
        let part = &rest[..size.min(rest.len())];
        let (max_states, work) = match part {
            [rule] => (usize::MAX, &mut { rule.share }),
            _ => {
                let code: usize = part.iter().map(|rule| rule.code.len()).sum();
                (2 * code, &mut work)
            }
        };
        let automaton = Automaton::build(program, part, max_states, work);
        let grown = automaton.map(|automaton| (automaton, part.len()));
        let done = grown.is_none() || part.len() == rest.len();
        size = if done { size.div_ceil(2) } else { 2 * size };
        fits = grown.or(fits);
        if let Some((automaton, len)) = fits.take_if(|_| done) {
            let (taken, left) = rest.split_at(len);
            joined.push((automaton, taken.iter().map(|rule| rule.number).collect()));
            rest = left;
        }
    }
    joined
}

#[cfg(test)]
#[path = "../tests/unit/regex.rs"]
mod tests;
