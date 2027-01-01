/// Code and bit length by symbol (RFC 7541). Entry 256 is EOS.
pub const CODES: [(u32, u8); 257] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
    (0x3fffffff, 30),
];

const SHORTEST: usize = 5;
/// EOS's length.
const LONGEST: usize = 30;

/// Left-aligned in 32 bits, so a code of a length lies below that length's `limit`.
struct Canonical {
    first: [u32; LONGEST + 1],
    offset: [u16; LONGEST + 1],
    limit: [u64; LONGEST + 1],
    symbols: [u16; 257],
}

static CANONICAL: Canonical = {
    let mut count = [0u32; LONGEST + 1];
    let mut s = 0;
    while s < CODES.len() {
        let len = CODES[s].1 as usize;
        assert!(SHORTEST <= len && len <= LONGEST);
        count[len] += 1;
        s += 1;
    }
    let mut first = [0u32; LONGEST + 1];
    let mut offset = [0u16; LONGEST + 1];
    let mut limit = [0u64; LONGEST + 1];
    let (mut code, mut index) = (0u32, 0u16);
    let mut len = 1;
    while len <= LONGEST {
        first[len] = code;
        offset[len] = index;
        code += count[len];
        index += count[len] as u16;
        limit[len] = (code as u64) << (32 - len);
        code <<= 1;
        len += 1;
    }
    // Every 32 bits begin with a code.
    assert!(limit[LONGEST] == 1 << 32);
    let mut symbols = [0u16; 257];
    let mut s = 0;
    while s < CODES.len() {
        let (code, len) = (CODES[s].0, CODES[s].1 as usize);
        assert!(
            first[len] <= code && code - first[len] < count[len],
            "not canonical"
        );
        symbols[offset[len] as usize + (code - first[len]) as usize] = s as u16;
        s += 1;
    }
    Canonical {
        first,
        offset,
        limit,
        symbols,
    }
};

static SHORT: [(u8, u8); 256] = {
    let mut short = [(0, 0); 256];
    let mut s = 0;
    while s < 256 {
        let (code, len) = CODES[s];
        if len <= 8 {
            let first = (code << (8 - len)) as usize;
            let mut at = first;
            while at < first + (1 << (8 - len)) {
                short[at] = (s as u8, len);
                at += 1;
            }
        }
        s += 1;
    }
    short
};

fn long(window: u64) -> (u16, usize) {
    let table = &CANONICAL;
    let len = (SHORTEST..LONGEST)
        .find(|&len| window < table.limit[len])
        .unwrap_or(LONGEST);
    let rank = (window >> (32 - len)) as usize - table.first[len] as usize;
    (table.symbols[usize::from(table.offset[len]) + rank], len)
}

pub fn decode(out: &mut Vec<u8>, mut input: &[u8]) -> Option<()> {
    let (mut acc, mut bits) = (0u64, 0usize);
    loop {
        if bits < LONGEST {
            if let Some(word) = input.first_chunk() {
                acc |= u64::from_be_bytes(*word) >> bits;
                let whole = (63 - bits) / 8;
                input = &input[whole..];
                bits += 8 * whole;
            } else {
                while let Some((&byte, rest)) = input.split_first().filter(|_| bits <= 56) {
                    acc |= u64::from(byte) << (56 - bits);
                    input = rest;
                    bits += 8;
                }
            }
        }
        let (symbol, len) = match SHORT[(acc >> 56) as usize] {
            (_, 0) => long(acc >> 32),
            (symbol, len) => (u16::from(symbol), usize::from(len)),
        };
        if len > bits {
            // RFC 7541: padding is at most 7 bits, all ones.
            return (bits <= 7 && acc | (u64::MAX >> bits) == u64::MAX).then_some(());
        }
        out.push(u8::try_from(symbol).ok()?);
        acc <<= len;
        bits -= len;
    }
}

pub fn encoded_len(input: &[u8]) -> usize {
    let bits: usize = input
        .iter()
        .map(|&byte| usize::from(CODES[usize::from(byte)].1))
        .sum();
    bits.div_ceil(8)
}

/// Padded with 1 bits.
pub fn encode(out: &mut Vec<u8>, input: &[u8]) {
    let mut acc: u64 = 0;
    let mut nbits: u32 = 0;
    for &byte in input {
        let (code, bits) = CODES[byte as usize];
        acc = (acc << bits) | u64::from(code);
        nbits += u32::from(bits);
        while nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
        }
        if nbits == 0 {
            acc = 0;
        } else {
            acc &= (1u64 << nbits) - 1;
        }
    }
    if nbits > 0 {
        let pad = 8 - nbits;
        acc = (acc << pad) | ((1u64 << pad) - 1);
        out.push(acc as u8);
    }
}

pub struct Numbered<const N: usize> {
    whole: [u8; N],
    rest: u64,
    bits: u32,
}

pub const fn whole_bytes(text: &str) -> usize {
    let (mut at, mut bits) = (0, 0);
    while at < text.len() {
        bits += CODES[text.as_bytes()[at] as usize].1 as usize;
        at += 1;
    }
    bits / 8
}

impl<const N: usize> Numbered<N> {
    const DIGIT_BITS: u32 = 10 * 6;

    pub const fn new(text: &str) -> Self {
        let (mut whole, mut rest, mut bits) = ([0; N], 0, 0);
        let (mut at, mut written) = (0, 0);
        while at < text.len() {
            let (code, len) = CODES[text.as_bytes()[at] as usize];
            rest = (rest << len) | code as u64;
            bits += len as u32;
            while bits >= 8 {
                bits -= 8;
                whole[written] = (rest >> bits) as u8;
                rest &= (1 << bits) - 1;
                written += 1;
            }
            at += 1;
        }
        assert!(written == N && bits + Self::DIGIT_BITS < u64::BITS);
        Self { whole, rest, bits }
    }

    pub const fn max_len(&self) -> usize {
        1 + N + (self.bits + Self::DIGIT_BITS).div_ceil(8) as usize
    }

    pub fn write(&self, out: &mut Vec<u8>, number: u32) {
        let mut digits = [0; 10];
        let (mut left, mut first) = (number, digits.len());
        loop {
            first -= 1;
            digits[first] = (left % 10) as u8;
            left /= 10;
            if left == 0 {
                break;
            }
        }
        let (mut acc, mut bits) = (self.rest, self.bits);
        for &digit in &digits[first..] {
            let (code, len) = CODES[usize::from(b'0' + digit)];
            acc = acc << len | u64::from(code);
            bits += u32::from(len);
        }
        let padded = acc << (u64::BITS - bits) | u64::MAX >> bits;
        let last = bits.div_ceil(8) as usize;
        out.push(0x80 | (N + last) as u8);
        out.extend_from_slice(&self.whole);
        out.extend_from_slice(&padded.to_be_bytes()[..last]);
    }
}

pub const LENGTH_VALUE: Numbered<0> = Numbered::new("");

#[cfg(test)]
#[path = "../tests/unit/huffman.rs"]
mod tests;
