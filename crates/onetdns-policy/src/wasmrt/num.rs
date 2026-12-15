//! Integer and floating-point instructions.
//!
//! Floats travel as bits. Where the host's float operations may return a signaling NaN unchanged
//! or pick a NaN by its own rules, the result is set explicitly: any NaN result here is quiet, as
//! the specification requires.

use super::value::Value;
use super::Error;

const F32_QUIET: u32 = 0x0040_0000;
const F64_QUIET: u64 = 0x0008_0000_0000_0000;

fn pop(s: &mut Vec<Value>) -> Value {
    s.pop().expect("validated operand")
}

fn overflow() -> Error {
    Error::trap("integer overflow")
}

fn divide_by_zero() -> Error {
    Error::trap("integer divide by zero")
}

fn invalid_conversion() -> Error {
    Error::trap("invalid conversion to integer")
}

pub(crate) fn f32_quiet(x: f32) -> f32 {
    f32::from_bits(x.to_bits() | F32_QUIET)
}

pub(crate) fn f64_quiet(x: f64) -> f64 {
    f64::from_bits(x.to_bits() | F64_QUIET)
}

macro_rules! rounding {
    ($name:ident, $t:ty, $quiet:ident, $f:ident) => {
        pub(crate) fn $name(x: $t) -> $t {
            if x.is_nan() {
                $quiet(x)
            } else {
                x.$f()
            }
        }
    };
}

rounding!(f32_ceil, f32, f32_quiet, ceil);
rounding!(f32_floor, f32, f32_quiet, floor);
rounding!(f32_trunc, f32, f32_quiet, trunc);
rounding!(f32_nearest, f32, f32_quiet, round_ties_even);
rounding!(f32_sqrt, f32, f32_quiet, sqrt);
rounding!(f64_ceil, f64, f64_quiet, ceil);
rounding!(f64_floor, f64, f64_quiet, floor);
rounding!(f64_trunc, f64, f64_quiet, trunc);
rounding!(f64_nearest, f64, f64_quiet, round_ties_even);
rounding!(f64_sqrt, f64, f64_quiet, sqrt);

macro_rules! min_max {
    ($min:ident, $max:ident, $t:ty) => {
        pub(crate) fn $min(a: $t, b: $t) -> $t {
            if a.is_nan() || b.is_nan() {
                <$t>::NAN
            } else if a == b {
                // Only zeros compare equal with different bits; -0 is the smaller.
                <$t>::from_bits(a.to_bits() | b.to_bits())
            } else if a < b {
                a
            } else {
                b
            }
        }

        pub(crate) fn $max(a: $t, b: $t) -> $t {
            if a.is_nan() || b.is_nan() {
                <$t>::NAN
            } else if a == b {
                <$t>::from_bits(a.to_bits() & b.to_bits())
            } else if a > b {
                a
            } else {
                b
            }
        }
    };
}

min_max!(f32_min, f32_max, f32);
min_max!(f64_min, f64_max, f64);

/// Truncates toward zero when the result fits; `lo` and `hi` are the exclusive bounds of the
/// representable range, compared exactly in f64.
fn trunc(x: f64, lo: f64, hi: f64) -> Result<f64, Error> {
    if x.is_nan() {
        return Err(invalid_conversion());
    }
    if x <= lo || x >= hi {
        return Err(overflow());
    }
    Ok(x.trunc())
}

const I32_LO: f64 = -2_147_483_649.0;
const I32_HI: f64 = 2_147_483_648.0;
const U32_HI: f64 = 4_294_967_296.0;
const I64_HI: f64 = 9_223_372_036_854_775_808.0;
const U64_HI: f64 = 18_446_744_073_709_551_616.0;

fn i64_trunc_s(x: f64) -> Result<i64, Error> {
    if x.is_nan() {
        return Err(invalid_conversion());
    }
    // -2^63 is exactly representable and in range; the next float down is not.
    if !(-I64_HI..I64_HI).contains(&x) {
        return Err(overflow());
    }
    Ok(x as i64)
}

fn promote(x: f32) -> f64 {
    if x.is_nan() {
        f64::NAN
    } else {
        f64::from(x)
    }
}

fn demote(x: f64) -> f32 {
    if x.is_nan() {
        f32::NAN
    } else {
        x as f32
    }
}

#[expect(clippy::too_many_lines, reason = "one arm per numeric opcode")]
pub(crate) fn exec(op: u16, s: &mut Vec<Value>) -> Result<(), Error> {
    macro_rules! un {
        ($get:ident, |$a:ident| $e:expr) => {{
            let $a = pop(s).$get();
            s.push($e);
        }};
    }
    macro_rules! bin {
        ($get:ident, |$a:ident, $b:ident| $e:expr) => {{
            let $b = pop(s).$get();
            let $a = pop(s).$get();
            s.push($e);
        }};
    }
    use Value::{I32, I64};
    let b32 = |c: bool| I32(i32::from(c));
    match op {
        0x45 => un!(i32, |a| b32(a == 0)),
        0x46 => bin!(i32, |a, b| b32(a == b)),
        0x47 => bin!(i32, |a, b| b32(a != b)),
        0x48 => bin!(i32, |a, b| b32(a < b)),
        0x49 => bin!(i32, |a, b| b32((a as u32) < (b as u32))),
        0x4a => bin!(i32, |a, b| b32(a > b)),
        0x4b => bin!(i32, |a, b| b32((a as u32) > (b as u32))),
        0x4c => bin!(i32, |a, b| b32(a <= b)),
        0x4d => bin!(i32, |a, b| b32((a as u32) <= (b as u32))),
        0x4e => bin!(i32, |a, b| b32(a >= b)),
        0x4f => bin!(i32, |a, b| b32((a as u32) >= (b as u32))),
        0x50 => un!(i64, |a| b32(a == 0)),
        0x51 => bin!(i64, |a, b| b32(a == b)),
        0x52 => bin!(i64, |a, b| b32(a != b)),
        0x53 => bin!(i64, |a, b| b32(a < b)),
        0x54 => bin!(i64, |a, b| b32((a as u64) < (b as u64))),
        0x55 => bin!(i64, |a, b| b32(a > b)),
        0x56 => bin!(i64, |a, b| b32((a as u64) > (b as u64))),
        0x57 => bin!(i64, |a, b| b32(a <= b)),
        0x58 => bin!(i64, |a, b| b32((a as u64) <= (b as u64))),
        0x59 => bin!(i64, |a, b| b32(a >= b)),
        0x5a => bin!(i64, |a, b| b32((a as u64) >= (b as u64))),
        0x5b => bin!(f32, |a, b| b32(a == b)),
        0x5c => bin!(f32, |a, b| b32(a != b)),
        0x5d => bin!(f32, |a, b| b32(a < b)),
        0x5e => bin!(f32, |a, b| b32(a > b)),
        0x5f => bin!(f32, |a, b| b32(a <= b)),
        0x60 => bin!(f32, |a, b| b32(a >= b)),
        0x61 => bin!(f64, |a, b| b32(a == b)),
        0x62 => bin!(f64, |a, b| b32(a != b)),
        0x63 => bin!(f64, |a, b| b32(a < b)),
        0x64 => bin!(f64, |a, b| b32(a > b)),
        0x65 => bin!(f64, |a, b| b32(a <= b)),
        0x66 => bin!(f64, |a, b| b32(a >= b)),
        0x67 => un!(i32, |a| I32(a.leading_zeros() as i32)),
        0x68 => un!(i32, |a| I32(a.trailing_zeros() as i32)),
        0x69 => un!(i32, |a| I32(a.count_ones() as i32)),
        0x6a => bin!(i32, |a, b| I32(a.wrapping_add(b))),
        0x6b => bin!(i32, |a, b| I32(a.wrapping_sub(b))),
        0x6c => bin!(i32, |a, b| I32(a.wrapping_mul(b))),
        0x6d..=0x70 => {
            let b = pop(s).i32();
            let a = pop(s).i32();
            if b == 0 {
                return Err(divide_by_zero());
            }
            s.push(I32(match op {
                0x6d => a.checked_div(b).ok_or_else(overflow)?,
                0x6e => ((a as u32) / (b as u32)) as i32,
                0x6f => a.wrapping_rem(b),
                _ => ((a as u32) % (b as u32)) as i32,
            }));
        }
        0x71 => bin!(i32, |a, b| I32(a & b)),
        0x72 => bin!(i32, |a, b| I32(a | b)),
        0x73 => bin!(i32, |a, b| I32(a ^ b)),
        0x74 => bin!(i32, |a, b| I32(a.wrapping_shl(b as u32))),
        0x75 => bin!(i32, |a, b| I32(a.wrapping_shr(b as u32))),
        0x76 => bin!(i32, |a, b| I32((a as u32).wrapping_shr(b as u32) as i32)),
        0x77 => bin!(i32, |a, b| I32(a.rotate_left(b as u32 % 32))),
        0x78 => bin!(i32, |a, b| I32(a.rotate_right(b as u32 % 32))),
        0x79 => un!(i64, |a| I64(i64::from(a.leading_zeros()))),
        0x7a => un!(i64, |a| I64(i64::from(a.trailing_zeros()))),
        0x7b => un!(i64, |a| I64(i64::from(a.count_ones()))),
        0x7c => bin!(i64, |a, b| I64(a.wrapping_add(b))),
        0x7d => bin!(i64, |a, b| I64(a.wrapping_sub(b))),
        0x7e => bin!(i64, |a, b| I64(a.wrapping_mul(b))),
        0x7f..=0x82 => {
            let b = pop(s).i64();
            let a = pop(s).i64();
            if b == 0 {
                return Err(divide_by_zero());
            }
            s.push(I64(match op {
                0x7f => a.checked_div(b).ok_or_else(overflow)?,
                0x80 => ((a as u64) / (b as u64)) as i64,
                0x81 => a.wrapping_rem(b),
                _ => ((a as u64) % (b as u64)) as i64,
            }));
        }
        0x83 => bin!(i64, |a, b| I64(a & b)),
        0x84 => bin!(i64, |a, b| I64(a | b)),
        0x85 => bin!(i64, |a, b| I64(a ^ b)),
        0x86 => bin!(i64, |a, b| I64(a.wrapping_shl(b as u32))),
        0x87 => bin!(i64, |a, b| I64(a.wrapping_shr(b as u32))),
        0x88 => bin!(i64, |a, b| I64((a as u64).wrapping_shr(b as u32) as i64)),
        0x89 => bin!(i64, |a, b| I64(a.rotate_left((b as u64 % 64) as u32))),
        0x8a => bin!(i64, |a, b| I64(a.rotate_right((b as u64 % 64) as u32))),
        0x8b => {
            let a = pop(s);
            s.push(Value::F32(bits32(a) & 0x7fff_ffff));
        }
        0x8c => {
            let a = pop(s);
            s.push(Value::F32(bits32(a) ^ 0x8000_0000));
        }
        0x8d => un!(f32, |a| Value::from_f32(f32_ceil(a))),
        0x8e => un!(f32, |a| Value::from_f32(f32_floor(a))),
        0x8f => un!(f32, |a| Value::from_f32(f32_trunc(a))),
        0x90 => un!(f32, |a| Value::from_f32(f32_nearest(a))),
        0x91 => un!(f32, |a| Value::from_f32(f32_sqrt(a))),
        0x92 => bin!(f32, |a, b| Value::from_f32(a + b)),
        0x93 => bin!(f32, |a, b| Value::from_f32(a - b)),
        0x94 => bin!(f32, |a, b| Value::from_f32(a * b)),
        0x95 => bin!(f32, |a, b| Value::from_f32(a / b)),
        0x96 => bin!(f32, |a, b| Value::from_f32(f32_min(a, b))),
        0x97 => bin!(f32, |a, b| Value::from_f32(f32_max(a, b))),
        0x98 => {
            let b = bits32(pop(s));
            let a = bits32(pop(s));
            s.push(Value::F32((a & 0x7fff_ffff) | (b & 0x8000_0000)));
        }
        0x99 => {
            let a = pop(s);
            s.push(Value::F64(bits64(a) & 0x7fff_ffff_ffff_ffff));
        }
        0x9a => {
            let a = pop(s);
            s.push(Value::F64(bits64(a) ^ 0x8000_0000_0000_0000));
        }
        0x9b => un!(f64, |a| Value::from_f64(f64_ceil(a))),
        0x9c => un!(f64, |a| Value::from_f64(f64_floor(a))),
        0x9d => un!(f64, |a| Value::from_f64(f64_trunc(a))),
        0x9e => un!(f64, |a| Value::from_f64(f64_nearest(a))),
        0x9f => un!(f64, |a| Value::from_f64(f64_sqrt(a))),
        0xa0 => bin!(f64, |a, b| Value::from_f64(a + b)),
        0xa1 => bin!(f64, |a, b| Value::from_f64(a - b)),
        0xa2 => bin!(f64, |a, b| Value::from_f64(a * b)),
        0xa3 => bin!(f64, |a, b| Value::from_f64(a / b)),
        0xa4 => bin!(f64, |a, b| Value::from_f64(f64_min(a, b))),
        0xa5 => bin!(f64, |a, b| Value::from_f64(f64_max(a, b))),
        0xa6 => {
            let b = bits64(pop(s));
            let a = bits64(pop(s));
            s.push(Value::F64(
                (a & 0x7fff_ffff_ffff_ffff) | (b & 0x8000_0000_0000_0000),
            ));
        }
        0xa7 => un!(i64, |a| I32(a as i32)),
        0xa8 => {
            let a = f64::from(pop(s).f32());
            s.push(I32(trunc(a, I32_LO, I32_HI)? as i32));
        }
        0xa9 => {
            let a = f64::from(pop(s).f32());
            s.push(I32(trunc(a, -1.0, U32_HI)? as u32 as i32));
        }
        0xaa => {
            let a = pop(s).f64();
            s.push(I32(trunc(a, I32_LO, I32_HI)? as i32));
        }
        0xab => {
            let a = pop(s).f64();
            s.push(I32(trunc(a, -1.0, U32_HI)? as u32 as i32));
        }
        0xac => un!(i32, |a| I64(i64::from(a))),
        0xad => un!(i32, |a| I64(i64::from(a as u32))),
        0xae => {
            let a = f64::from(pop(s).f32());
            s.push(I64(i64_trunc_s(a)?));
        }
        0xaf => {
            let a = f64::from(pop(s).f32());
            s.push(I64(trunc(a, -1.0, U64_HI)? as u64 as i64));
        }
        0xb0 => {
            let a = pop(s).f64();
            s.push(I64(i64_trunc_s(a)?));
        }
        0xb1 => {
            let a = pop(s).f64();
            s.push(I64(trunc(a, -1.0, U64_HI)? as u64 as i64));
        }
        0xb2 => un!(i32, |a| Value::from_f32(a as f32)),
        0xb3 => un!(i32, |a| Value::from_f32(a as u32 as f32)),
        0xb4 => un!(i64, |a| Value::from_f32(a as f32)),
        0xb5 => un!(i64, |a| Value::from_f32(a as u64 as f32)),
        0xb6 => un!(f64, |a| Value::from_f32(demote(a))),
        0xb7 => un!(i32, |a| Value::from_f64(f64::from(a))),
        0xb8 => un!(i32, |a| Value::from_f64(f64::from(a as u32))),
        0xb9 => un!(i64, |a| Value::from_f64(a as f64)),
        0xba => un!(i64, |a| Value::from_f64(a as u64 as f64)),
        0xbb => un!(f32, |a| Value::from_f64(promote(a))),
        0xbc => {
            let a = pop(s);
            s.push(I32(bits32(a) as i32));
        }
        0xbd => {
            let a = pop(s);
            s.push(I64(bits64(a) as i64));
        }
        0xbe => un!(i32, |a| Value::F32(a as u32)),
        0xbf => un!(i64, |a| Value::F64(a as u64)),
        0xc0 => un!(i32, |a| I32(i32::from(a as i8))),
        0xc1 => un!(i32, |a| I32(i32::from(a as i16))),
        0xc2 => un!(i64, |a| I64(i64::from(a as i8))),
        0xc3 => un!(i64, |a| I64(i64::from(a as i16))),
        0xc4 => un!(i64, |a| I64(i64::from(a as i32))),
        0xfc00 => un!(f32, |a| I32(a as i32)),
        0xfc01 => un!(f32, |a| I32(a as u32 as i32)),
        0xfc02 => un!(f64, |a| I32(a as i32)),
        0xfc03 => un!(f64, |a| I32(a as u32 as i32)),
        0xfc04 => un!(f32, |a| I64(a as i64)),
        0xfc05 => un!(f32, |a| I64(a as u64 as i64)),
        0xfc06 => un!(f64, |a| I64(a as i64)),
        0xfc07 => un!(f64, |a| I64(a as u64 as i64)),
        _ => unreachable!("validated numeric opcode 0x{op:x}"),
    }
    Ok(())
}

fn bits32(v: Value) -> u32 {
    match v {
        Value::F32(b) => b,
        other => unreachable!("validated code popped {other:?} for an f32"),
    }
}

fn bits64(v: Value) -> u64 {
    match v {
        Value::F64(b) => b,
        other => unreachable!("validated code popped {other:?} for an f64"),
    }
}
