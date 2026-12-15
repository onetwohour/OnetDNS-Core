//! 128-bit vector instructions. A vector is a `u128` whose little-endian bytes are its lanes.
//!
//! Relaxed instructions take one fixed choice each: the result of their strict counterpart, an
//! unfused multiply-add, and for the i7 dot products signed lanes with wrapping 16-bit sums.

use super::num::{
    f32_ceil, f32_floor, f32_max, f32_min, f32_nearest, f32_sqrt, f32_trunc, f64_ceil, f64_floor,
    f64_max, f64_min, f64_nearest, f64_sqrt, f64_trunc,
};
use super::value::Value;

fn pop(s: &mut Vec<Value>) -> u128 {
    s.pop().expect("validated operand").v128()
}

fn push(s: &mut Vec<Value>, v: u128) {
    s.push(Value::V128(v));
}

macro_rules! lane_fns {
    ($to:ident, $from:ident, $t:ty, $n:expr) => {
        fn $to(v: u128) -> [$t; $n] {
            const W: usize = 16 / $n;
            let b = v.to_le_bytes();
            std::array::from_fn(|i| {
                <$t>::from_le_bytes(b[i * W..(i + 1) * W].try_into().expect("lane width"))
            })
        }

        fn $from(a: [$t; $n]) -> u128 {
            const W: usize = 16 / $n;
            let mut b = [0u8; 16];
            for (i, x) in a.iter().enumerate() {
                b[i * W..(i + 1) * W].copy_from_slice(&x.to_le_bytes());
            }
            u128::from_le_bytes(b)
        }
    };
}

lane_fns!(i8s, from_i8s, i8, 16);
lane_fns!(u8s, from_u8s, u8, 16);
lane_fns!(i16s, from_i16s, i16, 8);
lane_fns!(u16s, from_u16s, u16, 8);
lane_fns!(i32s, from_i32s, i32, 4);
lane_fns!(u32s, from_u32s, u32, 4);
lane_fns!(i64s, from_i64s, i64, 2);
lane_fns!(u64s, from_u64s, u64, 2);
lane_fns!(f32s, from_f32s, f32, 4);
lane_fns!(f64s, from_f64s, f64, 2);

fn map<T: Copy, const N: usize>(a: [T; N], f: impl Fn(T) -> T) -> [T; N] {
    a.map(f)
}

fn zip<T: Copy, R, const N: usize>(a: [T; N], b: [T; N], f: impl Fn(T, T) -> R) -> [R; N] {
    std::array::from_fn(|i| f(a[i], b[i]))
}

/// All ones or zero, the result of a lane comparison.
macro_rules! mask {
    ($c:expr) => {
        if $c {
            -1
        } else {
            0
        }
    };
}

fn sat_i8(x: i32) -> i8 {
    x.clamp(i32::from(i8::MIN), i32::from(i8::MAX)) as i8
}

fn sat_u8(x: i32) -> u8 {
    x.clamp(0, i32::from(u8::MAX)) as u8
}

fn sat_i16(x: i32) -> i16 {
    x.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
}

fn sat_u16(x: i32) -> u16 {
    x.clamp(0, i32::from(u16::MAX)) as u16
}

fn q15mulr(a: i16, b: i16) -> i16 {
    sat_i16((i32::from(a) * i32::from(b) + 0x4000) >> 15)
}

fn demote(x: f64) -> f32 {
    if x.is_nan() {
        f32::NAN
    } else {
        x as f32
    }
}

fn promote(x: f32) -> f64 {
    if x.is_nan() {
        f64::NAN
    } else {
        f64::from(x)
    }
}

fn swizzle(a: u128, s: u128) -> u128 {
    let a = u8s(a);
    from_u8s(u8s(s).map(|i| if i < 16 { a[i as usize] } else { 0 }))
}

fn bitselect(a: u128, b: u128, c: u128) -> u128 {
    (a & c) | (b & !c)
}

fn dot_i7(a: u128, b: u128) -> [i16; 8] {
    let (a, b) = (i8s(a), i8s(b));
    std::array::from_fn(|i| {
        let x = i16::from(a[2 * i]) * i16::from(b[2 * i]);
        let y = i16::from(a[2 * i + 1]) * i16::from(b[2 * i + 1]);
        x.wrapping_add(y)
    })
}

/// Bytes a load reads, by SIMD opcode.
pub(crate) fn load_size(op: u16) -> usize {
    match op {
        0x00 => 16,
        0x07 => 1,
        0x08 => 2,
        0x09 | 0x5c => 4,
        _ => 8,
    }
}

/// The vector a load makes of the bytes it read, `raw` holding them little-endian.
pub(crate) fn load(op: u16, raw: u128) -> u128 {
    let low = raw as u64;
    match op {
        0x00 | 0x5c | 0x5d => raw,
        0x01 => from_i16s(std::array::from_fn(|i| i16::from((low >> (8 * i)) as i8))),
        0x02 => from_i16s(std::array::from_fn(|i| i16::from((low >> (8 * i)) as u8))),
        0x03 => from_i32s(std::array::from_fn(|i| i32::from((low >> (16 * i)) as i16))),
        0x04 => from_i32s(std::array::from_fn(|i| i32::from((low >> (16 * i)) as u16))),
        0x05 => from_i64s(std::array::from_fn(|i| i64::from((low >> (32 * i)) as i32))),
        0x06 => from_i64s(std::array::from_fn(|i| i64::from((low >> (32 * i)) as u32))),
        0x07 => from_u8s([low as u8; 16]),
        0x08 => from_u16s([low as u16; 8]),
        0x09 => from_u32s([low as u32; 4]),
        _ => from_u64s([low; 2]),
    }
}

pub(crate) fn shuffle(lanes: &[u8; 16], s: &mut Vec<Value>) {
    let b = u8s(pop(s));
    let a = u8s(pop(s));
    let out = lanes.map(|l| {
        if l < 16 {
            a[l as usize]
        } else {
            b[l as usize - 16]
        }
    });
    push(s, from_u8s(out));
}

/// Lane extraction and replacement.
pub(crate) fn lane(op: u16, lane: u8, s: &mut Vec<Value>) {
    let l = lane as usize;
    match op {
        0x15 | 0x16 => {
            let v = pop(s);
            let x = if op == 0x15 {
                i32::from(i8s(v)[l])
            } else {
                i32::from(u8s(v)[l])
            };
            s.push(Value::I32(x));
        }
        0x18 | 0x19 => {
            let v = pop(s);
            let x = if op == 0x18 {
                i32::from(i16s(v)[l])
            } else {
                i32::from(u16s(v)[l])
            };
            s.push(Value::I32(x));
        }
        0x1b => {
            let v = pop(s);
            s.push(Value::I32(i32s(v)[l]));
        }
        0x1d => {
            let v = pop(s);
            s.push(Value::I64(i64s(v)[l]));
        }
        0x1f => {
            let v = pop(s);
            s.push(Value::F32(u32s(v)[l]));
        }
        0x21 => {
            let v = pop(s);
            s.push(Value::F64(u64s(v)[l]));
        }
        _ => {
            let x = s.pop().expect("validated operand");
            let v = pop(s);
            let out = match (op, x) {
                (0x17, Value::I32(x)) => {
                    let mut a = u8s(v);
                    a[l] = x as u8;
                    from_u8s(a)
                }
                (0x1a, Value::I32(x)) => {
                    let mut a = u16s(v);
                    a[l] = x as u16;
                    from_u16s(a)
                }
                (0x1c, Value::I32(x)) => {
                    let mut a = i32s(v);
                    a[l] = x;
                    from_i32s(a)
                }
                (0x1e, Value::I64(x)) => {
                    let mut a = i64s(v);
                    a[l] = x;
                    from_i64s(a)
                }
                (0x20, Value::F32(x)) => {
                    let mut a = u32s(v);
                    a[l] = x;
                    from_u32s(a)
                }
                (0x22, Value::F64(x)) => {
                    let mut a = u64s(v);
                    a[l] = x;
                    from_u64s(a)
                }
                (op, x) => unreachable!("validated lane op 0x{op:x} with {x:?}"),
            };
            push(s, out);
        }
    }
}

fn trunc_sat_f32_s(x: f32) -> i32 {
    x as i32
}

fn trunc_sat_f32_u(x: f32) -> i32 {
    x as u32 as i32
}

pub(crate) fn exec(op: u16, s: &mut Vec<Value>) {
    // Splats and shifts take a scalar operand.
    match op {
        0x0f..=0x14 => {
            let x = s.pop().expect("validated operand");
            let v = match x {
                Value::I32(x) if op == 0x0f => from_u8s([x as u8; 16]),
                Value::I32(x) if op == 0x10 => from_u16s([x as u16; 8]),
                Value::I32(x) => from_u32s([x as u32; 4]),
                Value::I64(x) => from_u64s([x as u64; 2]),
                Value::F32(x) => from_u32s([x; 4]),
                Value::F64(x) => from_u64s([x; 2]),
                other => unreachable!("validated splat of {other:?}"),
            };
            push(s, v);
            return;
        }
        0x6b..=0x6d | 0x8b..=0x8d | 0xab..=0xad | 0xcb..=0xcd => {
            let n = s.pop().expect("validated operand").i32() as u32;
            let v = pop(s);
            let out = match op {
                0x6b => from_i8s(map(i8s(v), |x| x.wrapping_shl(n % 8))),
                0x6c => from_i8s(map(i8s(v), |x| x.wrapping_shr(n % 8))),
                0x6d => from_u8s(map(u8s(v), |x| x.wrapping_shr(n % 8))),
                0x8b => from_i16s(map(i16s(v), |x| x.wrapping_shl(n % 16))),
                0x8c => from_i16s(map(i16s(v), |x| x.wrapping_shr(n % 16))),
                0x8d => from_u16s(map(u16s(v), |x| x.wrapping_shr(n % 16))),
                0xab => from_i32s(map(i32s(v), |x| x.wrapping_shl(n))),
                0xac => from_i32s(map(i32s(v), |x| x.wrapping_shr(n))),
                0xad => from_u32s(map(u32s(v), |x| x.wrapping_shr(n))),
                0xcb => from_i64s(map(i64s(v), |x| x.wrapping_shl(n))),
                0xcc => from_i64s(map(i64s(v), |x| x.wrapping_shr(n))),
                _ => from_u64s(map(u64s(v), |x| x.wrapping_shr(n))),
            };
            push(s, out);
            return;
        }
        _ => {}
    }
    // Ternary operations.
    if matches!(op, 0x52 | 0x105..=0x10c | 0x113) {
        let c = pop(s);
        let b = pop(s);
        let a = pop(s);
        let out = match op {
            0x52 | 0x109..=0x10c => bitselect(a, b, c),
            0x105 => from_f32s(std::array::from_fn(|i| {
                f32s(a)[i] * f32s(b)[i] + f32s(c)[i]
            })),
            0x106 => from_f32s(std::array::from_fn(|i| {
                -(f32s(a)[i] * f32s(b)[i]) + f32s(c)[i]
            })),
            0x107 => from_f64s(std::array::from_fn(|i| {
                f64s(a)[i] * f64s(b)[i] + f64s(c)[i]
            })),
            0x108 => from_f64s(std::array::from_fn(|i| {
                -(f64s(a)[i] * f64s(b)[i]) + f64s(c)[i]
            })),
            _ => {
                let t = dot_i7(a, b);
                let c = i32s(c);
                from_i32s(std::array::from_fn(|i| {
                    (i32::from(t[2 * i]) + i32::from(t[2 * i + 1])).wrapping_add(c[i])
                }))
            }
        };
        push(s, out);
        return;
    }
    // Operations reducing a vector to an i32.
    if matches!(
        op,
        0x53 | 0x63 | 0x64 | 0x83 | 0x84 | 0xa3 | 0xa4 | 0xc3 | 0xc4
    ) {
        let v = pop(s);
        let x = match op {
            0x53 => i32::from(v != 0),
            0x63 => i32::from(u8s(v).iter().all(|x| *x != 0)),
            0x83 => i32::from(u16s(v).iter().all(|x| *x != 0)),
            0xa3 => i32::from(u32s(v).iter().all(|x| *x != 0)),
            0xc3 => i32::from(u64s(v).iter().all(|x| *x != 0)),
            0x64 => bitmask(&i8s(v).map(|x| x < 0)),
            0x84 => bitmask(&i16s(v).map(|x| x < 0)),
            0xa4 => bitmask(&i32s(v).map(|x| x < 0)),
            _ => bitmask(&i64s(v).map(|x| x < 0)),
        };
        s.push(Value::I32(x));
        return;
    }
    if is_unary(op) {
        let v = pop(s);
        push(s, unary(op, v));
        return;
    }
    let b = pop(s);
    let a = pop(s);
    push(s, binary(op, a, b));
}

fn bitmask(signs: &[bool]) -> i32 {
    signs
        .iter()
        .enumerate()
        .fold(0, |m, (i, neg)| m | (i32::from(*neg) << i))
}

fn is_unary(op: u16) -> bool {
    matches!(
        op,
        0x4d | 0x5e
            | 0x5f
            | 0x60..=0x62
            | 0x67..=0x6a
            | 0x74
            | 0x75
            | 0x7a
            | 0x7c..=0x81
            | 0x87..=0x8a
            | 0x94
            | 0xa0
            | 0xa1
            | 0xa7..=0xaa
            | 0xc0
            | 0xc1
            | 0xc7..=0xca
            | 0xe0
            | 0xe1
            | 0xe3
            | 0xec
            | 0xed
            | 0xef
            | 0xf8..=0xff
            | 0x101..=0x104
    )
}

#[expect(clippy::too_many_lines, reason = "one arm per SIMD opcode")]
fn unary(op: u16, v: u128) -> u128 {
    match op {
        0x4d => !v,
        0x5e => {
            let a = f64s(v);
            from_f32s([demote(a[0]), demote(a[1]), 0.0, 0.0])
        }
        0x5f => {
            let a = f32s(v);
            from_f64s([promote(a[0]), promote(a[1])])
        }
        0x60 => from_i8s(map(i8s(v), i8::wrapping_abs)),
        0x61 => from_i8s(map(i8s(v), i8::wrapping_neg)),
        0x62 => from_u8s(map(u8s(v), |x| x.count_ones() as u8)),
        0x67 => from_f32s(map(f32s(v), f32_ceil)),
        0x68 => from_f32s(map(f32s(v), f32_floor)),
        0x69 => from_f32s(map(f32s(v), f32_trunc)),
        0x6a => from_f32s(map(f32s(v), f32_nearest)),
        0x74 => from_f64s(map(f64s(v), f64_ceil)),
        0x75 => from_f64s(map(f64s(v), f64_floor)),
        0x7a => from_f64s(map(f64s(v), f64_trunc)),
        0x94 => from_f64s(map(f64s(v), f64_nearest)),
        0x7c => {
            let a = i8s(v);
            from_i16s(std::array::from_fn(|i| {
                i16::from(a[2 * i]) + i16::from(a[2 * i + 1])
            }))
        }
        0x7d => {
            let a = u8s(v);
            from_u16s(std::array::from_fn(|i| {
                u16::from(a[2 * i]) + u16::from(a[2 * i + 1])
            }))
        }
        0x7e => {
            let a = i16s(v);
            from_i32s(std::array::from_fn(|i| {
                i32::from(a[2 * i]) + i32::from(a[2 * i + 1])
            }))
        }
        0x7f => {
            let a = u16s(v);
            from_u32s(std::array::from_fn(|i| {
                u32::from(a[2 * i]) + u32::from(a[2 * i + 1])
            }))
        }
        0x80 => from_i16s(map(i16s(v), i16::wrapping_abs)),
        0x81 => from_i16s(map(i16s(v), i16::wrapping_neg)),
        0x87..=0x8a => {
            let off = if op == 0x88 || op == 0x8a { 8 } else { 0 };
            if op <= 0x88 {
                let a = i8s(v);
                from_i16s(std::array::from_fn(|i| i16::from(a[off + i])))
            } else {
                let a = u8s(v);
                from_u16s(std::array::from_fn(|i| u16::from(a[off + i])))
            }
        }
        0xa0 => from_i32s(map(i32s(v), i32::wrapping_abs)),
        0xa1 => from_i32s(map(i32s(v), i32::wrapping_neg)),
        0xa7..=0xaa => {
            let off = if op == 0xa8 || op == 0xaa { 4 } else { 0 };
            if op <= 0xa8 {
                let a = i16s(v);
                from_i32s(std::array::from_fn(|i| i32::from(a[off + i])))
            } else {
                let a = u16s(v);
                from_u32s(std::array::from_fn(|i| u32::from(a[off + i])))
            }
        }
        0xc0 => from_i64s(map(i64s(v), i64::wrapping_abs)),
        0xc1 => from_i64s(map(i64s(v), i64::wrapping_neg)),
        0xc7..=0xca => {
            let off = if op == 0xc8 || op == 0xca { 2 } else { 0 };
            if op <= 0xc8 {
                let a = i32s(v);
                from_i64s(std::array::from_fn(|i| i64::from(a[off + i])))
            } else {
                let a = u32s(v);
                from_u64s(std::array::from_fn(|i| u64::from(a[off + i])))
            }
        }
        0xe0 => from_u32s(map(u32s(v), |x| x & 0x7fff_ffff)),
        0xe1 => from_u32s(map(u32s(v), |x| x ^ 0x8000_0000)),
        0xe3 => from_f32s(map(f32s(v), f32_sqrt)),
        0xec => from_u64s(map(u64s(v), |x| x & 0x7fff_ffff_ffff_ffff)),
        0xed => from_u64s(map(u64s(v), |x| x ^ 0x8000_0000_0000_0000)),
        0xef => from_f64s(map(f64s(v), f64_sqrt)),
        0xf8 | 0x101 => from_i32s(f32s(v).map(trunc_sat_f32_s)),
        0xf9 | 0x102 => from_i32s(f32s(v).map(trunc_sat_f32_u)),
        0xfa => from_f32s(i32s(v).map(|x| x as f32)),
        0xfb => from_f32s(u32s(v).map(|x| x as f32)),
        0xfc | 0x103 => {
            let a = f64s(v);
            from_i32s([a[0] as i32, a[1] as i32, 0, 0])
        }
        0xfd | 0x104 => {
            let a = f64s(v);
            from_u32s([a[0] as u32, a[1] as u32, 0, 0])
        }
        0xfe => {
            let a = i32s(v);
            from_f64s([f64::from(a[0]), f64::from(a[1])])
        }
        0xff => {
            let a = u32s(v);
            from_f64s([f64::from(a[0]), f64::from(a[1])])
        }
        _ => unreachable!("validated unary SIMD opcode 0x{op:x}"),
    }
}

#[expect(clippy::too_many_lines, reason = "one arm per SIMD opcode")]
fn binary(op: u16, a: u128, b: u128) -> u128 {
    match op {
        0x0e | 0x100 => swizzle(a, b),
        0x23 => from_i8s(zip(i8s(a), i8s(b), |x, y| mask!(x == y))),
        0x24 => from_i8s(zip(i8s(a), i8s(b), |x, y| mask!(x != y))),
        0x25 => from_i8s(zip(i8s(a), i8s(b), |x, y| mask!(x < y))),
        0x26 => from_i8s(zip(u8s(a), u8s(b), |x, y| mask!(x < y))),
        0x27 => from_i8s(zip(i8s(a), i8s(b), |x, y| mask!(x > y))),
        0x28 => from_i8s(zip(u8s(a), u8s(b), |x, y| mask!(x > y))),
        0x29 => from_i8s(zip(i8s(a), i8s(b), |x, y| mask!(x <= y))),
        0x2a => from_i8s(zip(u8s(a), u8s(b), |x, y| mask!(x <= y))),
        0x2b => from_i8s(zip(i8s(a), i8s(b), |x, y| mask!(x >= y))),
        0x2c => from_i8s(zip(u8s(a), u8s(b), |x, y| mask!(x >= y))),
        0x2d => from_i16s(zip(i16s(a), i16s(b), |x, y| mask!(x == y))),
        0x2e => from_i16s(zip(i16s(a), i16s(b), |x, y| mask!(x != y))),
        0x2f => from_i16s(zip(i16s(a), i16s(b), |x, y| mask!(x < y))),
        0x30 => from_i16s(zip(u16s(a), u16s(b), |x, y| mask!(x < y))),
        0x31 => from_i16s(zip(i16s(a), i16s(b), |x, y| mask!(x > y))),
        0x32 => from_i16s(zip(u16s(a), u16s(b), |x, y| mask!(x > y))),
        0x33 => from_i16s(zip(i16s(a), i16s(b), |x, y| mask!(x <= y))),
        0x34 => from_i16s(zip(u16s(a), u16s(b), |x, y| mask!(x <= y))),
        0x35 => from_i16s(zip(i16s(a), i16s(b), |x, y| mask!(x >= y))),
        0x36 => from_i16s(zip(u16s(a), u16s(b), |x, y| mask!(x >= y))),
        0x37 => from_i32s(zip(i32s(a), i32s(b), |x, y| mask!(x == y))),
        0x38 => from_i32s(zip(i32s(a), i32s(b), |x, y| mask!(x != y))),
        0x39 => from_i32s(zip(i32s(a), i32s(b), |x, y| mask!(x < y))),
        0x3a => from_i32s(zip(u32s(a), u32s(b), |x, y| mask!(x < y))),
        0x3b => from_i32s(zip(i32s(a), i32s(b), |x, y| mask!(x > y))),
        0x3c => from_i32s(zip(u32s(a), u32s(b), |x, y| mask!(x > y))),
        0x3d => from_i32s(zip(i32s(a), i32s(b), |x, y| mask!(x <= y))),
        0x3e => from_i32s(zip(u32s(a), u32s(b), |x, y| mask!(x <= y))),
        0x3f => from_i32s(zip(i32s(a), i32s(b), |x, y| mask!(x >= y))),
        0x40 => from_i32s(zip(u32s(a), u32s(b), |x, y| mask!(x >= y))),
        0x41 => from_i32s(zip(f32s(a), f32s(b), |x, y| mask!(x == y))),
        0x42 => from_i32s(zip(f32s(a), f32s(b), |x, y| mask!(x != y))),
        0x43 => from_i32s(zip(f32s(a), f32s(b), |x, y| mask!(x < y))),
        0x44 => from_i32s(zip(f32s(a), f32s(b), |x, y| mask!(x > y))),
        0x45 => from_i32s(zip(f32s(a), f32s(b), |x, y| mask!(x <= y))),
        0x46 => from_i32s(zip(f32s(a), f32s(b), |x, y| mask!(x >= y))),
        0x47 => from_i64s(zip(f64s(a), f64s(b), |x, y| mask!(x == y))),
        0x48 => from_i64s(zip(f64s(a), f64s(b), |x, y| mask!(x != y))),
        0x49 => from_i64s(zip(f64s(a), f64s(b), |x, y| mask!(x < y))),
        0x4a => from_i64s(zip(f64s(a), f64s(b), |x, y| mask!(x > y))),
        0x4b => from_i64s(zip(f64s(a), f64s(b), |x, y| mask!(x <= y))),
        0x4c => from_i64s(zip(f64s(a), f64s(b), |x, y| mask!(x >= y))),
        0x4e => a & b,
        0x4f => a & !b,
        0x50 => a | b,
        0x51 => a ^ b,
        0x65 => {
            let (x, y) = (i16s(a), i16s(b));
            from_i8s(std::array::from_fn(|i| {
                sat_i8(i32::from(if i < 8 { x[i] } else { y[i - 8] }))
            }))
        }
        0x66 => {
            let (x, y) = (i16s(a), i16s(b));
            from_u8s(std::array::from_fn(|i| {
                sat_u8(i32::from(if i < 8 { x[i] } else { y[i - 8] }))
            }))
        }
        0x85 => {
            let (x, y) = (i32s(a), i32s(b));
            from_i16s(std::array::from_fn(|i| {
                sat_i16(if i < 4 { x[i] } else { y[i - 4] })
            }))
        }
        0x86 => {
            let (x, y) = (i32s(a), i32s(b));
            from_u16s(std::array::from_fn(|i| {
                sat_u16(if i < 4 { x[i] } else { y[i - 4] })
            }))
        }
        0x6e => from_i8s(zip(i8s(a), i8s(b), i8::wrapping_add)),
        0x6f => from_i8s(zip(i8s(a), i8s(b), i8::saturating_add)),
        0x70 => from_u8s(zip(u8s(a), u8s(b), u8::saturating_add)),
        0x71 => from_i8s(zip(i8s(a), i8s(b), i8::wrapping_sub)),
        0x72 => from_i8s(zip(i8s(a), i8s(b), i8::saturating_sub)),
        0x73 => from_u8s(zip(u8s(a), u8s(b), u8::saturating_sub)),
        0x76 => from_i8s(zip(i8s(a), i8s(b), std::cmp::min)),
        0x77 => from_u8s(zip(u8s(a), u8s(b), std::cmp::min)),
        0x78 => from_i8s(zip(i8s(a), i8s(b), std::cmp::max)),
        0x79 => from_u8s(zip(u8s(a), u8s(b), std::cmp::max)),
        0x7b => from_u8s(zip(u8s(a), u8s(b), |x, y| {
            (u16::from(x) + u16::from(y)).div_ceil(2) as u8
        })),
        0x82 | 0x111 => from_i16s(zip(i16s(a), i16s(b), q15mulr)),
        0x8e => from_i16s(zip(i16s(a), i16s(b), i16::wrapping_add)),
        0x8f => from_i16s(zip(i16s(a), i16s(b), i16::saturating_add)),
        0x90 => from_u16s(zip(u16s(a), u16s(b), u16::saturating_add)),
        0x91 => from_i16s(zip(i16s(a), i16s(b), i16::wrapping_sub)),
        0x92 => from_i16s(zip(i16s(a), i16s(b), i16::saturating_sub)),
        0x93 => from_u16s(zip(u16s(a), u16s(b), u16::saturating_sub)),
        0x95 => from_i16s(zip(i16s(a), i16s(b), i16::wrapping_mul)),
        0x96 => from_i16s(zip(i16s(a), i16s(b), std::cmp::min)),
        0x97 => from_u16s(zip(u16s(a), u16s(b), std::cmp::min)),
        0x98 => from_i16s(zip(i16s(a), i16s(b), std::cmp::max)),
        0x99 => from_u16s(zip(u16s(a), u16s(b), std::cmp::max)),
        0x9b => from_u16s(zip(u16s(a), u16s(b), |x, y| {
            (u32::from(x) + u32::from(y)).div_ceil(2) as u16
        })),
        0x9c..=0x9f => {
            let off = if op == 0x9d || op == 0x9f { 8 } else { 0 };
            if op <= 0x9d {
                let (x, y) = (i8s(a), i8s(b));
                from_i16s(std::array::from_fn(|i| {
                    i16::from(x[off + i]) * i16::from(y[off + i])
                }))
            } else {
                let (x, y) = (u8s(a), u8s(b));
                from_u16s(std::array::from_fn(|i| {
                    u16::from(x[off + i]) * u16::from(y[off + i])
                }))
            }
        }
        0xae => from_i32s(zip(i32s(a), i32s(b), i32::wrapping_add)),
        0xb1 => from_i32s(zip(i32s(a), i32s(b), i32::wrapping_sub)),
        0xb5 => from_i32s(zip(i32s(a), i32s(b), i32::wrapping_mul)),
        0xb6 => from_i32s(zip(i32s(a), i32s(b), std::cmp::min)),
        0xb7 => from_u32s(zip(u32s(a), u32s(b), std::cmp::min)),
        0xb8 => from_i32s(zip(i32s(a), i32s(b), std::cmp::max)),
        0xb9 => from_u32s(zip(u32s(a), u32s(b), std::cmp::max)),
        0xba => {
            let (x, y) = (i16s(a), i16s(b));
            from_i32s(std::array::from_fn(|i| {
                (i32::from(x[2 * i]) * i32::from(y[2 * i]))
                    .wrapping_add(i32::from(x[2 * i + 1]) * i32::from(y[2 * i + 1]))
            }))
        }
        0xbc..=0xbf => {
            let off = if op == 0xbd || op == 0xbf { 4 } else { 0 };
            if op <= 0xbd {
                let (x, y) = (i16s(a), i16s(b));
                from_i32s(std::array::from_fn(|i| {
                    i32::from(x[off + i]) * i32::from(y[off + i])
                }))
            } else {
                let (x, y) = (u16s(a), u16s(b));
                from_u32s(std::array::from_fn(|i| {
                    u32::from(x[off + i]) * u32::from(y[off + i])
                }))
            }
        }
        0xce => from_i64s(zip(i64s(a), i64s(b), i64::wrapping_add)),
        0xd1 => from_i64s(zip(i64s(a), i64s(b), i64::wrapping_sub)),
        0xd5 => from_i64s(zip(i64s(a), i64s(b), i64::wrapping_mul)),
        0xd6 => from_i64s(zip(i64s(a), i64s(b), |x, y| mask!(x == y))),
        0xd7 => from_i64s(zip(i64s(a), i64s(b), |x, y| mask!(x != y))),
        0xd8 => from_i64s(zip(i64s(a), i64s(b), |x, y| mask!(x < y))),
        0xd9 => from_i64s(zip(i64s(a), i64s(b), |x, y| mask!(x > y))),
        0xda => from_i64s(zip(i64s(a), i64s(b), |x, y| mask!(x <= y))),
        0xdb => from_i64s(zip(i64s(a), i64s(b), |x, y| mask!(x >= y))),
        0xdc..=0xdf => {
            let off = if op == 0xdd || op == 0xdf { 2 } else { 0 };
            if op <= 0xdd {
                let (x, y) = (i32s(a), i32s(b));
                from_i64s(std::array::from_fn(|i| {
                    i64::from(x[off + i]) * i64::from(y[off + i])
                }))
            } else {
                let (x, y) = (u32s(a), u32s(b));
                from_u64s(std::array::from_fn(|i| {
                    u64::from(x[off + i]) * u64::from(y[off + i])
                }))
            }
        }
        0xe4 => from_f32s(zip(f32s(a), f32s(b), |x, y| x + y)),
        0xe5 => from_f32s(zip(f32s(a), f32s(b), |x, y| x - y)),
        0xe6 => from_f32s(zip(f32s(a), f32s(b), |x, y| x * y)),
        0xe7 => from_f32s(zip(f32s(a), f32s(b), |x, y| x / y)),
        0xe8 | 0x10d => from_f32s(zip(f32s(a), f32s(b), f32_min)),
        0xe9 | 0x10e => from_f32s(zip(f32s(a), f32s(b), f32_max)),
        0xea => from_u32s(pminmax32(a, b, true)),
        0xeb => from_u32s(pminmax32(a, b, false)),
        0xf0 => from_f64s(zip(f64s(a), f64s(b), |x, y| x + y)),
        0xf1 => from_f64s(zip(f64s(a), f64s(b), |x, y| x - y)),
        0xf2 => from_f64s(zip(f64s(a), f64s(b), |x, y| x * y)),
        0xf3 => from_f64s(zip(f64s(a), f64s(b), |x, y| x / y)),
        0xf4 | 0x10f => from_f64s(zip(f64s(a), f64s(b), f64_min)),
        0xf5 | 0x110 => from_f64s(zip(f64s(a), f64s(b), f64_max)),
        0xf6 => from_u64s(pminmax64(a, b, true)),
        0xf7 => from_u64s(pminmax64(a, b, false)),
        0x112 => from_i16s(dot_i7(a, b)),
        _ => unreachable!("validated binary SIMD opcode 0x{op:x}"),
    }
}

/// pmin and pmax return one operand's bits unchanged, NaN payloads included.
fn pminmax32(a: u128, b: u128, min: bool) -> [u32; 4] {
    let (x, y) = (f32s(a), f32s(b));
    let (xb, yb) = (u32s(a), u32s(b));
    std::array::from_fn(|i| {
        let take_y = if min { y[i] < x[i] } else { x[i] < y[i] };
        if take_y {
            yb[i]
        } else {
            xb[i]
        }
    })
}

fn pminmax64(a: u128, b: u128, min: bool) -> [u64; 2] {
    let (x, y) = (f64s(a), f64s(b));
    let (xb, yb) = (u64s(a), u64s(b));
    std::array::from_fn(|i| {
        let take_y = if min { y[i] < x[i] } else { x[i] < y[i] };
        if take_y {
            yb[i]
        } else {
            xb[i]
        }
    })
}
