use std::collections::HashMap;
use std::rc::Rc;

use onetdns_proto::heap_block;

use super::parse::{Inst, Look, Program, CODE_BYTES};
use super::{ByteSet, Rule};

type State = u16;

const DEAD: State = 0;

#[derive(Debug)]
pub(super) struct Automaton {
    classes: Box<[u8; 256]>,
    width: usize,
    next: Box<[State]>,
    start: State,
    last_quiet: State,
    reports: Box<[u32]>,
    report_ends: Box<[u32]>,
}

impl Automaton {
    pub(super) fn build(
        program: &Program,
        rules: &[Rule],
        max_states: usize,
        work: &mut usize,
    ) -> Option<Self> {
        let code: usize = rules.iter().map(|rule| rule.code.len()).sum();
        *work = work.checked_sub(code * CODE_BYTES)?;
        let mut builder = Builder::new(program, rules, max_states, work);
        let start = builder.start(rules)?;
        let mut state = 1;
        while state < builder.kernels.len() {
            builder.fill(state)?;
            state += 1;
        }
        let automaton = builder.finish(start);
        *work = work.checked_sub(automaton.held())?;
        Some(automaton)
    }

    pub(super) fn held(&self) -> usize {
        let lists = heap_block(size_of_val(&*self.next))
            + heap_block(size_of_val(&*self.reports))
            + heap_block(size_of_val(&*self.report_ends));
        size_of::<Self>() + heap_block(size_of_val(&*self.classes)) + lists
    }

    pub(super) fn scan<'a>(&'a self, text: &[u8], mut found: impl FnMut(&'a [u32])) {
        let mut state = self.start;
        self.report(state, &mut found);
        for &byte in text {
            state = self.step(state, usize::from(self.classes[usize::from(byte)]));
            if state.wrapping_sub(1) >= self.last_quiet {
                if state == DEAD {
                    return;
                }
                self.report(state, &mut found);
            }
        }
        self.report(self.step(state, self.width - 1), &mut found);
    }

    fn step(&self, state: State, class: usize) -> State {
        self.next[usize::from(state) * self.width + class]
    }

    fn report<'a>(&'a self, state: State, found: &mut impl FnMut(&'a [u32])) {
        if state > self.last_quiet {
            let at = usize::from(state - self.last_quiet);
            let [start, end] = [at - 1, at].map(|at| self.report_ends[at] as usize);
            found(&self.reports[start..end]);
        }
    }

    pub(super) fn forgets(&self) -> bool {
        let usual = |state: State| {
            let mut next: [State; 26] = std::array::from_fn(|letter| {
                let class = self.classes[usize::from(b'a') + letter];
                self.step(state, class.into())
            });
            next.sort_unstable();
            let most = next[next.len() / 2];
            let count = next.iter().filter(|&&state| state == most).count();
            (count > next.len() / 2).then_some(most)
        };
        let states = (self.next.len() / self.width) as State;
        let quiet = |state: State| state <= self.last_quiet;
        usual(self.start).is_some_and(|rest| {
            quiet(self.start) && quiet(rest) && (1..states).all(|state| usual(state) == Some(rest))
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Behind {
    Other,
    Word,
    Newline,
    Start,
}

#[derive(Clone, Copy)]
enum Ahead {
    Unknown,
    Byte(Behind),
    End,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Kernel {
    behind: Behind,
    waiting: Rc<[u32]>,
    reports: Rc<[u32]>,
}

struct Settled {
    proof: u32,
    rule: u32,
    after: Vec<u32>,
}

struct Builder<'w> {
    code: Vec<Inst>,
    copy_before: Vec<u32>,
    entries: Vec<u32>,
    sets: Vec<ByteSet>,
    wide: Vec<bool>,
    any: Vec<bool>,
    classes: Box<[u8; 256]>,
    kinds: Vec<Behind>,
    resident: Vec<u32>,
    restarts: bool,
    first_hint: u32,
    max_states: usize,
    work: &'w mut usize,
    kernels: Vec<Kernel>,
    states: HashMap<Kernel, State>,
    next: Vec<State>,
    idle: Vec<Option<State>>,
    settled: HashMap<u32, Option<Rc<Settled>>>,
    marks: Vec<u32>,
    mark: u32,
    stack: Vec<u32>,
}

impl<'w> Builder<'w> {
    fn new(program: &Program, rules: &[Rule], max_states: usize, work: &'w mut usize) -> Self {
        let (mut code, mut copy_before) = (Vec::new(), Vec::new());
        let mut entries = Vec::with_capacity(rules.len());
        for rule in rules {
            entries.push(code.len() as u32);
            code.extend_from_slice(&program.code[rule.code.clone()]);
            copy_before.extend_from_slice(&program.copy_before[rule.code.clone()]);
        }
        let (mut words, mut lines) = (false, false);
        let mut local = HashMap::new();
        let mut used = Vec::new();
        for inst in &mut code {
            match inst {
                Inst::Set(set) => {
                    *set = *local.entry(*set).or_insert_with(|| {
                        used.push(program.sets[*set as usize]);
                        used.len() as u32 - 1
                    });
                }
                Inst::Look(Look::WordEdge | Look::NotWordEdge) => words = true,
                Inst::Look(Look::LineStart | Look::LineEnd) => lines = true,
                _ => {}
            }
        }
        let (classes, kinds) = classes(&used, words, lines);
        let mut sets = vec![ByteSet::default(); used.len()];
        for byte in 0..=255u8 {
            let class = classes[usize::from(byte)];
            for (_, set) in used
                .iter()
                .zip(&mut sets)
                .filter(|(set, _)| set.contains(byte))
            {
                set.insert(class, class);
            }
        }
        let letters = |set: &ByteSet| (b'a'..=b'z').filter(|&letter| set.contains(letter)).count();
        let columns = kinds.len() + 1;
        Self {
            wide: used.iter().map(|set| letters(set) > 26 / 2).collect(),
            any: used.iter().map(|&set| set == ByteSet::ALL).collect(),
            marks: vec![0; code.len()],
            code,
            copy_before,
            entries,
            sets,
            classes,
            kinds,
            resident: Vec::new(),
            restarts: false,
            first_hint: rules
                .iter()
                .filter_map(|rule| rule.hint)
                .min()
                .unwrap_or(u32::MAX),
            max_states,
            work,
            kernels: vec![Kernel {
                behind: Behind::Other,
                waiting: Rc::default(),
                reports: Rc::default(),
            }],
            states: HashMap::new(),
            next: vec![DEAD; columns],
            idle: vec![None; (Behind::Start as usize + 1) * columns],
            settled: HashMap::new(),
            mark: 0,
            stack: Vec::new(),
        }
    }

    fn width(&self) -> usize {
        self.kinds.len() + 1
    }

    fn start(&mut self, rules: &[Rule]) -> Option<State> {
        self.find_resident();
        for (at, rule) in rules.iter().enumerate() {
            if let Some(hint) = rule.hint {
                let start = self.entries[at];
                self.stop_at_wide(start..start + rule.code.len() as u32, hint);
            }
        }
        let mut reports = Vec::new();
        for (entry, rule) in std::mem::take(&mut self.entries).into_iter().zip(rules) {
            let waiting = self.waiting(&[entry], Behind::Start);
            match waiting.into_iter().find_map(|at| self.reported(at)) {
                Some(reported) => {
                    let code = entry..entry + rule.code.len() as u32;
                    self.resident.retain(|at| !code.contains(at));
                    reports.push(reported);
                }
                None => self.entries.push(entry),
            }
        }
        let entries = self.entries.clone();
        self.restarts = !self.resident.is_empty()
            || [Behind::Other, Behind::Word, Behind::Newline]
                .into_iter()
                .any(|behind| !self.waiting(&entries, behind).is_empty());
        self.state(Behind::Start, Vec::new(), reports)
    }

    fn find_resident(&mut self) {
        let entries = self.entries.clone();
        let mut always: Option<Vec<u32>> = None;
        for class in 0..self.kinds.len() {
            let (mut waiting, _) = self.advance(&entries, Behind::Start, class, DEAD);
            if let Some(always) = &always {
                waiting.retain(|at| always.binary_search(at).is_ok());
            }
            always = Some(waiting);
        }
        let always = always.unwrap_or_default();
        for &at in &always {
            if self.takes_any(at) {
                let after = self.waiting(&[at + 1], Behind::Other);
                if after.contains(&at) && after.iter().all(|at| always.binary_search(at).is_ok()) {
                    self.resident.extend(after);
                }
            }
        }
        self.resident.sort_unstable();
        self.resident.dedup();
    }

    fn stop_at_wide(&mut self, code: std::ops::Range<u32>, hint: u32) {
        for at in code {
            let stops = match self.code[at as usize] {
                Inst::Set(set) => {
                    self.wide[set as usize] && self.resident.binary_search(&at).is_err()
                }
                Inst::Match(_) => true,
                _ => false,
            };
            if stops {
                self.code[at as usize] = Inst::Match(hint);
            }
        }
    }

    fn entry(&self, at: u32) -> usize {
        self.entries.partition_point(|&entry| entry <= at)
    }

    fn takes_any(&self, at: u32) -> bool {
        matches!(self.code[at as usize], Inst::Set(set) if self.any[set as usize])
    }

    fn reported(&self, at: u32) -> Option<u32> {
        match self.code[at as usize] {
            Inst::Match(rule) => Some(rule),
            _ => None,
        }
    }

    fn spend(&mut self, work: usize) {
        *self.work = self.work.saturating_sub(work);
    }

    fn mark(&mut self, at: u32) -> bool {
        std::mem::replace(&mut self.marks[at as usize], self.mark) != self.mark
    }

    fn waiting(&mut self, from: &[u32], behind: Behind) -> Vec<u32> {
        let mut waiting = Vec::new();
        self.mark += 1;
        for &at in from {
            self.follow(at, behind, Ahead::Unknown, &mut waiting);
        }
        waiting
    }

    fn follow(&mut self, at: u32, behind: Behind, ahead: Ahead, found: &mut Vec<u32>) {
        self.stack.push(at);
        while let Some(at) = self.stack.pop() {
            self.spend(1);
            if !self.mark(at) {
                continue;
            }
            match self.code[at as usize] {
                Inst::Set(_) | Inst::Match(_) => found.push(at),
                Inst::Jump(by) => self.stack.push(at.wrapping_add_signed(by)),
                Inst::Fork(by) => {
                    self.stack.push(at.wrapping_add_signed(by));
                    self.stack.push(at + 1);
                }
                Inst::Look(look) => match holds(look, behind, ahead) {
                    Some(true) => self.stack.push(at + 1),
                    Some(false) => {}
                    None => found.push(at),
                },
            }
        }
    }

    fn fill(&mut self, state: usize) -> Option<()> {
        let Kernel {
            behind, waiting, ..
        } = self.kernels[state].clone();
        let mut taken = ByteSet::default();
        let (mut looks, mut ends) = (false, false);
        for &at in &*waiting {
            match self.code[at as usize] {
                Inst::Set(set) => taken.union(&self.sets[set as usize]),
                Inst::Look(Look::End) => ends = true,
                _ => looks = true,
            }
        }
        let width = self.width();
        *self.work = self.work.checked_sub(width + waiting.len())?;
        for class in 0..width {
            let mut next = self.idle(behind, class)?;
            let end = class + 1 == width;
            if looks || end && ends || !end && taken.contains(class as u8) {
                let (waiting, reports) = self.advance(&waiting, behind, class, next);
                next = self.state(self.behind(class), waiting, reports)?;
            }
            self.next[state * width + class] = next;
        }
        Some(())
    }

    fn idle(&mut self, behind: Behind, class: usize) -> Option<State> {
        let slot = behind as usize * self.width() + class;
        if self.idle[slot].is_none() {
            let mut from = self.entries.clone();
            if behind != Behind::Start {
                from.extend(&self.resident);
            }
            let (waiting, reports) = self.advance(&from, behind, class, DEAD);
            self.idle[slot] = Some(self.state(self.behind(class), waiting, reports)?);
        }
        self.idle[slot]
    }

    fn behind(&self, class: usize) -> Behind {
        self.kinds.get(class).copied().unwrap_or(Behind::Other)
    }

    fn advance(
        &mut self,
        from: &[u32],
        behind: Behind,
        class: usize,
        idle: State,
    ) -> (Vec<u32>, Vec<u32>) {
        let ahead = self.kinds.get(class);
        let ahead = ahead.map_or(Ahead::End, |&kind| Ahead::Byte(kind));
        let mut here = Vec::new();
        self.mark += 1;
        for &at in from {
            self.follow(at, behind, ahead, &mut here);
        }
        let idle = self.kernels[usize::from(idle)].clone();
        self.spend(idle.waiting.len() + self.resident.len());
        self.mark += 1;
        for at in (0..self.resident.len()).map(|index| self.resident[index]) {
            self.marks[at as usize] = self.mark;
        }
        for &at in &*idle.waiting {
            self.marks[at as usize] = self.mark;
        }
        let behind = self.behind(class);
        let mut waiting = Vec::new();
        for at in here {
            match self.code[at as usize] {
                Inst::Match(_) => waiting.push(at),
                Inst::Set(set) if class < self.kinds.len() => {
                    if self.sets[set as usize].contains(class as u8) {
                        self.follow(at + 1, behind, Ahead::Unknown, &mut waiting);
                    }
                }
                _ => {}
            }
        }
        waiting.retain(|&at| !self.covered(at));
        let mut reports = idle.reports.to_vec();
        self.settle(&mut waiting, &mut reports);
        waiting.sort_unstable();
        let mut hinted = Vec::new();
        waiting.retain(|&at| match self.code[at as usize] {
            Inst::Match(number) => {
                reports.push(number);
                if number >= self.first_hint {
                    hinted.push(self.entry(at));
                }
                false
            }
            _ => true,
        });
        if !hinted.is_empty() {
            waiting.retain(|&at| hinted.binary_search(&self.entry(at)).is_err());
        }
        waiting.extend(&*idle.waiting);
        waiting.sort_unstable();
        (waiting, reports)
    }

    fn covered(&mut self, mut at: u32) -> bool {
        loop {
            self.spend(1);
            let back = self.copy_before[at as usize];
            if back == 0 {
                return false;
            }
            at -= back;
            if self.marks[at as usize] == self.mark {
                return true;
            }
        }
    }

    fn settle(&mut self, waiting: &mut Vec<u32>, reports: &mut Vec<u32>) {
        let loops = waiting.iter().copied().filter(|&at| self.takes_any(at));
        for at in loops.collect::<Vec<u32>>() {
            if let Some(settled) = self.settled(at) {
                self.spend(waiting.len());
                if waiting.contains(&settled.proof) {
                    waiting.retain(|at| !settled.after.contains(at));
                    reports.push(settled.rule);
                }
            }
        }
    }

    fn settled(&mut self, at: u32) -> Option<Rc<Settled>> {
        if let Some(known) = self.settled.get(&at) {
            return known.clone();
        }
        let after = self.waiting(&[at + 1], Behind::Other);
        let mut found = None;
        for &proof in after.iter().filter(|_| after.contains(&at)) {
            let rule = match self.code[proof as usize] {
                Inst::Match(rule) => Some(rule),
                Inst::Look(Look::End) => {
                    let then = self.waiting(&[proof + 1], Behind::Other);
                    then.into_iter().find_map(|at| self.reported(at))
                }
                _ => None,
            };
            if let Some(rule) = rule {
                found = Some((proof, rule));
                break;
            }
        }
        let settled = found.map(|(proof, rule)| Rc::new(Settled { proof, rule, after }));
        self.settled.insert(at, settled.clone());
        settled
    }

    fn state(&mut self, behind: Behind, waiting: Vec<u32>, mut reports: Vec<u32>) -> Option<State> {
        let over = waiting.is_empty() && reports.is_empty() && !self.restarts;
        if over && behind != Behind::Start {
            return Some(DEAD);
        }
        reports.sort_unstable();
        reports.dedup();
        let kernel = Kernel {
            behind,
            waiting: waiting.into(),
            reports: reports.into(),
        };
        if let Some(&state) = self.states.get(&kernel) {
            return Some(state);
        }
        let state = State::try_from(self.kernels.len()).ok()?;
        if usize::from(state) > self.max_states {
            return None;
        }
        let held = 2 * size_of::<Kernel>()
            + size_of_val(&*kernel.waiting)
            + size_of_val(&*kernel.reports)
            + self.width() * size_of::<State>();
        *self.work = self.work.checked_sub(held)?;
        self.next.resize(self.next.len() + self.width(), DEAD);
        self.states.insert(kernel.clone(), state);
        self.kernels.push(kernel);
        Some(state)
    }

    fn finish(self, start: State) -> Automaton {
        let width = self.width();
        let quiet = |&state: &usize| self.kernels[state].reports.is_empty();
        let (mut order, loud): (Vec<usize>, Vec<usize>) = (0..self.kernels.len()).partition(quiet);
        let last_quiet = (order.len() - 1) as State;
        let mut reports = Vec::new();
        let mut report_ends = vec![0];
        for &state in &loud {
            reports.extend_from_slice(&self.kernels[state].reports);
            report_ends.push(reports.len() as u32);
        }
        order.extend(loud);
        let mut numbers = vec![DEAD; order.len()];
        for (number, &state) in order.iter().enumerate() {
            numbers[state] = number as State;
        }
        let rows = order
            .iter()
            .map(|&state| &self.next[state * width..][..width]);
        Automaton {
            classes: self.classes,
            width,
            next: rows
                .flatten()
                .map(|&next| numbers[usize::from(next)])
                .collect(),
            start: numbers[usize::from(start)],
            last_quiet,
            reports: reports.into(),
            report_ends: report_ends.into(),
        }
    }
}

fn classes(sets: &[ByteSet], words: bool, lines: bool) -> (Box<[u8; 256]>, Vec<Behind>) {
    let kind = |byte: u8| match byte {
        b'\n' if lines => Behind::Newline,
        b'0'..=b'9' | b'A'..=b'Z' | b'_' | b'a'..=b'z' if words => Behind::Word,
        _ => Behind::Other,
    };
    let of = |kind: &dyn Fn(u8) -> bool| {
        let mut set = ByteSet::default();
        (0..=255)
            .filter(|&byte| kind(byte))
            .for_each(|byte| set.insert(byte, byte));
        set
    };
    let newlines = of(&|byte| kind(byte) == Behind::Newline);
    let words = of(&|byte| kind(byte) == Behind::Word);
    let mut classes = Box::new([0; 256]);
    let mut count = 1;
    for set in [newlines, words].iter().chain(sets) {
        let mut whole = [true; 256];
        for byte in 0..=255u8 {
            whole[usize::from(classes[usize::from(byte)])] &= set.contains(byte);
        }
        let mut moved = [None; 256];
        for byte in (0..=255u8).filter(|&byte| set.contains(byte)) {
            let class = &mut classes[usize::from(byte)];
            if !whole[usize::from(*class)] {
                *class = *moved[usize::from(*class)].get_or_insert_with(|| {
                    count += 1;
                    (count - 1) as u8
                });
            }
        }
    }
    let mut kinds = vec![Behind::Other; count];
    for byte in 0..=255u8 {
        kinds[usize::from(classes[usize::from(byte)])] = kind(byte);
    }
    (classes, kinds)
}

fn holds(look: Look, behind: Behind, ahead: Ahead) -> Option<bool> {
    let word = behind == Behind::Word;
    Some(match (look, ahead) {
        (Look::Start, _) => behind == Behind::Start,
        (Look::LineStart, _) => matches!(behind, Behind::Start | Behind::Newline),
        (_, Ahead::Unknown) => return None,
        (Look::End, ahead) => matches!(ahead, Ahead::End),
        (Look::LineEnd, ahead) => matches!(ahead, Ahead::End | Ahead::Byte(Behind::Newline)),
        (Look::WordEdge, ahead) => word != matches!(ahead, Ahead::Byte(Behind::Word)),
        (Look::NotWordEdge, ahead) => word == matches!(ahead, Ahead::Byte(Behind::Word)),
    })
}
