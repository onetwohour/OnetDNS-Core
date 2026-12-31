use std::collections::HashMap;
use std::ops::Range;

use super::{ByteSet, Error};

#[derive(Debug, Clone, Copy)]
pub(super) enum Inst {
    Set(u32),
    Look(Look),
    Jump(i32),
    Fork(i32),
    Match(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Look {
    Start,
    End,
    LineStart,
    LineEnd,
    WordEdge,
    NotWordEdge,
}

const NOP: Inst = Inst::Jump(1);

pub(super) const CODE_BYTES: usize = size_of::<Inst>() + size_of::<u32>();

#[derive(Default)]
pub(super) struct Program {
    pub(super) code: Vec<Inst>,
    pub(super) copy_before: Vec<u32>,
    pub(super) sets: Vec<ByteSet>,
    set_ids: HashMap<ByteSet, u32>,
}

impl Program {
    pub(super) fn add(
        &mut self,
        pattern: &str,
        rule: u32,
        max_code: usize,
    ) -> Result<Range<usize>, Error> {
        let start = self.code.len();
        let mut parser = Parser {
            pattern: pattern.as_bytes(),
            at: 0,
            flags: Flags::default(),
            groups: Vec::new(),
            max_code: start + max_code,
            program: self,
        };
        if let Err(error) = parser.parse(rule) {
            self.code.truncate(start);
            self.copy_before.truncate(start);
            return Err(error);
        }
        Ok(start..self.code.len())
    }

    fn set(&mut self, set: ByteSet) -> Inst {
        let next = self.sets.len() as u32;
        let id = *self.set_ids.entry(set).or_insert(next);
        if id == next {
            self.sets.push(set);
        }
        Inst::Set(id)
    }
}

#[derive(Clone, Copy, Default)]
struct Flags {
    ignore_case: bool,
    multiline: bool,
    extended: bool,
}

impl Flags {
    fn set(&mut self, flag: u8, on: bool) -> bool {
        match flag {
            b'i' => self.ignore_case = on,
            b's' => {}
            b'm' => self.multiline = on,
            b'x' => self.extended = on,
            _ => return false,
        }
        true
    }
}

struct Group {
    start: usize,
    branch: usize,
    last_jump: Option<usize>,
    outer: Flags,
}

struct Parser<'p> {
    pattern: &'p [u8],
    at: usize,
    flags: Flags,
    groups: Vec<Group>,
    max_code: usize,
    program: &'p mut Program,
}

const WORD: [(u8, u8); 4] = [(b'0', b'9'), (b'A', b'Z'), (b'_', b'_'), (b'a', b'z')];
const SPACE: [(u8, u8); 2] = [(b'\t', b'\r'), (b' ', b' ')];
const DIGIT: [(u8, u8); 1] = [(b'0', b'9')];

fn error<T>(text: &str) -> Result<T, Error> {
    Err(Error(text.to_string()))
}

impl Parser<'_> {
    fn parse(&mut self, rule: u32) -> Result<(), Error> {
        self.open_group(self.flags)?;
        loop {
            self.skip_extended();
            let Some(byte) = self.bump() else { break };
            let atom = self.program.code.len();
            let start = match byte {
                b'|' => {
                    self.alternative()?;
                    continue;
                }
                b'(' => {
                    self.open()?;
                    continue;
                }
                b')' if self.groups.len() == 1 => {
                    return error("Unmatched closing parenthesis");
                }
                b')' => self.close(),
                b'*' | b'+' | b'?' => return error("Quantifier has nothing to repeat"),
                b'{' if self.bounds()?.is_some() => {
                    return error("Quantifier has nothing to repeat")
                }
                _ => {
                    let inst = self.atom(byte)?;
                    self.emit(inst)?;
                    atom
                }
            };
            self.quantifier(start, byte == b')')?;
        }
        if self.groups.len() > 1 {
            return error("Missing closing parenthesis");
        }
        self.close();
        self.emit(Inst::Match(rule))
    }

    fn peek(&self) -> Option<u8> {
        self.pattern.get(self.at).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at += 1;
        Some(byte)
    }

    fn eat(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        self.at += usize::from(found);
        found
    }

    fn skip_extended(&mut self) {
        while self.flags.extended {
            match self.peek() {
                Some(b'#') => {
                    let rest = &self.pattern[self.at..];
                    let line = rest.iter().position(|&byte| byte == b'\n');
                    self.at += line.map_or(rest.len(), |line| line + 1);
                }
                Some(byte) if byte.is_ascii_whitespace() => self.at += 1,
                _ => return,
            }
        }
    }

    fn emit(&mut self, inst: Inst) -> Result<(), Error> {
        self.fits(1)?;
        self.program.code.push(inst);
        self.program.copy_before.push(0);
        Ok(())
    }

    fn fits(&self, more: usize) -> Result<(), Error> {
        if self.program.code.len().saturating_add(more) > self.max_code {
            return error("Regex is too large");
        }
        Ok(())
    }

    fn alternative(&mut self) -> Result<(), Error> {
        let jump = self.program.code.len();
        self.emit(NOP)?;
        self.emit(NOP)?;
        if let Some(group) = self.groups.last_mut() {
            let back = group.last_jump.map_or(0, |last| jump - last);
            self.program.code[jump] = Inst::Jump(back as i32);
            self.program.code[group.branch] = Inst::Fork((jump + 1 - group.branch) as i32);
            group.branch = jump + 1;
            group.last_jump = Some(jump);
        }
        Ok(())
    }

    fn open(&mut self) -> Result<(), Error> {
        let outer = self.flags;
        if self.eat(b'?') && !self.group_flags()? {
            return Ok(());
        }
        self.open_group(outer)
    }

    fn open_group(&mut self, outer: Flags) -> Result<(), Error> {
        let start = self.program.code.len();
        self.emit(NOP)?;
        self.emit(NOP)?;
        self.groups.push(Group {
            start,
            branch: start + 1,
            last_jump: None,
            outer,
        });
        Ok(())
    }

    fn group_flags(&mut self) -> Result<bool, Error> {
        let mut on = true;
        loop {
            match self.bump() {
                Some(b':') => return Ok(true),
                Some(b')') => return Ok(false),
                Some(b'-') if on => on = false,
                Some(flag) if self.flags.set(flag, on) => {}
                _ => return error("Unsupported (?...) group"),
            }
        }
    }

    fn close(&mut self) -> usize {
        let end = self.program.code.len();
        let Some(group) = self.groups.pop() else {
            return end;
        };
        let mut next = group.last_jump;
        while let Some(at) = next {
            let Inst::Jump(back) = self.program.code[at] else {
                break;
            };
            self.program.code[at] = Inst::Jump((end - at) as i32);
            next = (back != 0).then(|| at - back as usize);
        }
        self.flags = group.outer;
        group.start
    }

    fn atom(&mut self, byte: u8) -> Result<Inst, Error> {
        let set = match byte {
            // A newline too: a name is not lines, and one in it must not get past a rule.
            b'.' => ByteSet::ALL,
            b'^' if self.flags.multiline => return Ok(Inst::Look(Look::LineStart)),
            b'^' => return Ok(Inst::Look(Look::Start)),
            b'$' if self.flags.multiline => return Ok(Inst::Look(Look::LineEnd)),
            b'$' => return Ok(Inst::Look(Look::End)),
            b'[' => self.class()?,
            b'\\' => match self.peek() {
                Some(b'b') => {
                    self.at += 1;
                    return Ok(Inst::Look(Look::WordEdge));
                }
                Some(b'B') => {
                    self.at += 1;
                    return Ok(Inst::Look(Look::NotWordEdge));
                }
                _ => match self.escape()? {
                    Escape::Byte(byte) => ByteSet::of(&[(byte, byte)]),
                    Escape::Set(set) => set,
                },
            },
            byte => ByteSet::of(&[(byte, byte)]),
        };
        Ok(self.program.set(self.cased(set)))
    }

    fn cased(&self, mut set: ByteSet) -> ByteSet {
        if self.flags.ignore_case {
            for lower in b'a'..=b'z' {
                let upper = lower.to_ascii_uppercase();
                if set.contains(lower) || set.contains(upper) {
                    set.insert(lower, lower);
                    set.insert(upper, upper);
                }
            }
        }
        set
    }

    fn class(&mut self) -> Result<ByteSet, Error> {
        let negated = self.eat(b'^');
        let mut set = ByteSet::default();
        let mut first = true;
        while first || !self.eat(b']') {
            first = false;
            let low = match self.class_item()? {
                Escape::Byte(byte) => byte,
                Escape::Set(items) => {
                    set.union(&items);
                    continue;
                }
            };
            let ranges = self.peek() == Some(b'-')
                && !matches!(self.pattern.get(self.at + 1), None | Some(b']'));
            if !ranges {
                set.insert(low, low);
                continue;
            }
            self.at += 1;
            match self.class_item()? {
                Escape::Byte(high) if high >= low => set.insert(low, high),
                _ => return error("Invalid character class range"),
            }
        }
        set = self.cased(set);
        if negated {
            set.complement();
        }
        Ok(set)
    }

    fn class_item(&mut self) -> Result<Escape, Error> {
        match self.bump() {
            None => error("Unclosed character class"),
            Some(b'\\') if self.eat(b'b') => Ok(Escape::Byte(0x08)),
            Some(b'\\') => self.escape(),
            Some(byte) => Ok(Escape::Byte(byte)),
        }
    }

    fn escape(&mut self) -> Result<Escape, Error> {
        let Some(byte) = self.bump() else {
            return error("Trailing backslash in pattern");
        };
        let ranges: &[(u8, u8)] = match byte.to_ascii_lowercase() {
            b'd' => &DIGIT,
            b'w' => &WORD,
            b's' => &SPACE,
            _ => &[],
        };
        if !ranges.is_empty() {
            let mut set = ByteSet::of(ranges);
            if byte.is_ascii_uppercase() {
                set.complement();
            }
            return Ok(Escape::Set(set));
        }
        Ok(Escape::Byte(match byte {
            b'n' => b'\n',
            b't' => b'\t',
            b'r' => b'\r',
            b'f' => 0x0C,
            b'v' => 0x0B,
            b'0' => 0,
            b'x' => self.hex_byte()?,
            b'1'..=b'9' => return error("Backreferences are not supported"),
            byte if byte.is_ascii_alphanumeric() => {
                return Err(Error(format!("Unsupported escape \\{}", char::from(byte))))
            }
            byte => byte,
        }))
    }

    fn hex_byte(&mut self) -> Result<u8, Error> {
        let mut value = 0;
        for _ in 0..2 {
            let digit = self.bump().and_then(|byte| char::from(byte).to_digit(16));
            let Some(digit) = digit else {
                return error("\\x needs two hex digits");
            };
            value = value * 16 + digit as u8;
        }
        Ok(value)
    }

    fn quantifier(&mut self, start: usize, group: bool) -> Result<(), Error> {
        self.skip_extended();
        let (min, max) = match self.peek() {
            Some(b'*') => (0, None),
            Some(b'+') => (1, None),
            Some(b'?') => (0, Some(1)),
            Some(b'{') => {
                self.at += 1;
                match self.bounds()? {
                    Some((min, max)) => return self.quantified(start, group, min, max),
                    None => {
                        self.at -= 1;
                        return Ok(());
                    }
                }
            }
            _ => return Ok(()),
        };
        self.at += 1;
        self.quantified(start, group, min, max)
    }

    fn bounds(&mut self) -> Result<Option<(usize, Option<usize>)>, Error> {
        let start = self.at;
        let min = self.number();
        let max = match (min, self.eat(b',')) {
            (Some(min), false) => Some(Some(min)),
            (Some(_), true) if self.peek() == Some(b'}') => Some(None),
            (Some(_), true) => self.number().map(Some),
            (None, _) => None,
        };
        let (Some(min), Some(max), true) = (min, max, self.eat(b'}')) else {
            self.at = start;
            return Ok(None);
        };
        if max.is_some_and(|max| max < min) {
            return error("Repetition range is reversed");
        }
        Ok(Some((min, max)))
    }

    fn number(&mut self) -> Option<usize> {
        let digits = &self.pattern[self.at..];
        let len = digits
            .iter()
            .position(|byte| !byte.is_ascii_digit())
            .unwrap_or(digits.len());
        self.at += len;
        (len > 0).then(|| {
            digits[..len].iter().fold(0, |number: usize, digit| {
                let digit = usize::from(digit - b'0');
                number.saturating_mul(10).saturating_add(digit)
            })
        })
    }

    fn quantified(
        &mut self,
        start: usize,
        group: bool,
        min: usize,
        max: Option<usize>,
    ) -> Result<(), Error> {
        self.eat(b'?');
        if max == Some(0) {
            self.program.code.truncate(start);
            self.program.copy_before.truncate(start);
            return Ok(());
        }
        if min == 0 && !group {
            self.fits(1)?;
            self.program.code.insert(start, NOP);
            self.program.copy_before.insert(start, 0);
        }
        let body = start + usize::from(min == 0 || group);
        let len = self.program.code.len() - body;
        for _ in 1..min {
            self.copy(body, len)?;
        }
        let Some(max) = max else {
            if min == 0 {
                self.program.code[start] = Inst::Fork(len as i32 + 2);
            }
            return self.emit(Inst::Fork(-(len as i32)));
        };
        let optional = max - min;
        self.fits(optional.saturating_mul(len + 1))?;
        for left in (1..=optional).rev() {
            let past = Inst::Fork((left * (len + 1)) as i32);
            if min == 0 && left == optional {
                self.program.code[start] = past;
                continue;
            }
            self.emit(past)?;
            let copy = self.program.code.len();
            self.copy(body, len)?;
            for before in &mut self.program.copy_before[copy..] {
                if *before == 0 {
                    *before = len as u32 + 1;
                }
            }
        }
        Ok(())
    }

    fn copy(&mut self, body: usize, len: usize) -> Result<(), Error> {
        self.fits(len)?;
        self.program.code.extend_from_within(body..body + len);
        self.program
            .copy_before
            .extend_from_within(body..body + len);
        Ok(())
    }
}

enum Escape {
    Byte(u8),
    Set(ByteSet),
}
