//! The vector instructions (prefix 0xFD).

use super::Compiler;
use crate::wasmrt::op::{ConstValue, Op};
use crate::wasmrt::types::ValType;
use crate::wasmrt::Error;

use ValType::{F32, F64, I32, I64, V128};

impl Compiler<'_, '_, '_> {
    #[expect(clippy::too_many_lines, reason = "one arm per SIMD opcode")]
    pub(super) fn simd(&mut self) -> Result<(), Error> {
        let sub = self.r.u32()?;
        if self.constant.is_some() && sub != 0x0c {
            return Err(Error::invalid("constant expression required"));
        }
        let op = u16::try_from(sub).map_err(|_| Error::malformed("illegal opcode"))?;
        match op {
            0x00..=0x0b | 0x5c | 0x5d => {
                let max_align = match op {
                    0x00 | 0x0b => 4,
                    0x01..=0x06 | 0x0a | 0x5d => 3,
                    0x07 => 0,
                    0x08 => 1,
                    _ => 2,
                };
                let (mem, offset, at) = self.memarg(max_align)?;
                if op == 0x0b {
                    self.pop_expect(V128)?;
                    self.pop_expect(at)?;
                    self.emit(Op::Store {
                        op: 0xfd00 + op,
                        mem,
                        offset,
                    });
                } else {
                    self.pop_expect(at)?;
                    self.push(V128);
                    self.emit(Op::Load {
                        op: 0xfd00 + op,
                        mem,
                        offset,
                    });
                }
            }
            0x54..=0x5b => {
                let width = (op - 0x54) % 4;
                let (mem, offset, at) = self.memarg(u32::from(width))?;
                let lane = self.r.byte()?;
                if lane >= 16 >> width {
                    return Err(Error::invalid("invalid lane index"));
                }
                self.pop_expect(V128)?;
                self.pop_expect(at)?;
                if op <= 0x57 {
                    self.push(V128);
                    self.emit(Op::LoadLane {
                        op,
                        mem,
                        offset,
                        lane,
                    });
                } else {
                    self.emit(Op::StoreLane {
                        op,
                        mem,
                        offset,
                        lane,
                    });
                }
            }
            0x0c => {
                let v = self.r.v128()?;
                self.push(V128);
                self.emit(Op::Const(ConstValue::V128(v)));
            }
            0x0d => {
                let mut lanes = [0u8; 16];
                for lane in &mut lanes {
                    *lane = self.r.byte()?;
                    if *lane >= 32 {
                        return Err(Error::invalid("invalid lane index"));
                    }
                }
                self.pop_expect(V128)?;
                self.pop_expect(V128)?;
                self.push(V128);
                self.emit(Op::Shuffle(Box::new(lanes)));
            }
            0x15..=0x22 => {
                let lane = self.r.byte()?;
                let (lanes, scalar) = match op {
                    0x15..=0x17 => (16, I32),
                    0x18..=0x1a => (8, I32),
                    0x1b | 0x1c => (4, I32),
                    0x1d | 0x1e => (2, I64),
                    0x1f | 0x20 => (4, F32),
                    _ => (2, F64),
                };
                if lane >= lanes {
                    return Err(Error::invalid("invalid lane index"));
                }
                let replace = matches!(op, 0x17 | 0x1a | 0x1c | 0x1e | 0x20 | 0x22);
                if replace {
                    self.pop_expect(scalar)?;
                    self.pop_expect(V128)?;
                    self.push(V128);
                } else {
                    self.pop_expect(V128)?;
                    self.push(scalar);
                }
                self.emit(Op::SimdLane(op, lane));
            }
            _ => {
                let (params, result) =
                    simd_sig(op).ok_or_else(|| Error::malformed("illegal opcode"))?;
                self.pop_vals(params)?;
                self.push(result);
                self.emit(Op::Simd(op));
            }
        }
        Ok(())
    }
}

/// Operand and result types of the SIMD instructions without immediates, by opcode.
fn simd_sig(op: u16) -> Option<(&'static [ValType], ValType)> {
    const V: &[ValType] = &[V128];
    const VV: &[ValType] = &[V128, V128];
    const VVV: &[ValType] = &[V128, V128, V128];
    const VI: &[ValType] = &[V128, I32];
    Some(match op {
        0x0e => (VV, V128),
        0x0f..=0x11 => (&[I32], V128),
        0x12 => (&[I64], V128),
        0x13 => (&[F32], V128),
        0x14 => (&[F64], V128),
        0x23..=0x4c => (VV, V128),
        0x4d => (V, V128),
        0x4e..=0x51 => (VV, V128),
        0x52 => (VVV, V128),
        0x53 => (V, I32),
        0x5e | 0x5f => (V, V128),
        0x60..=0x62 => (V, V128),
        0x63 | 0x64 => (V, I32),
        0x65 | 0x66 => (VV, V128),
        0x67..=0x6a => (V, V128),
        0x6b..=0x6d => (VI, V128),
        0x6e..=0x73 => (VV, V128),
        0x74 | 0x75 => (V, V128),
        0x76..=0x79 => (VV, V128),
        0x7a => (V, V128),
        0x7b => (VV, V128),
        0x7c..=0x7f => (V, V128),
        0x80 | 0x81 => (V, V128),
        0x82 => (VV, V128),
        0x83 | 0x84 => (V, I32),
        0x85 | 0x86 => (VV, V128),
        0x87..=0x8a => (V, V128),
        0x8b..=0x8d => (VI, V128),
        0x8e..=0x93 => (VV, V128),
        0x94 => (V, V128),
        0x95..=0x99 | 0x9b..=0x9f => (VV, V128),
        0xa0 | 0xa1 => (V, V128),
        0xa3 | 0xa4 => (V, I32),
        0xa7..=0xaa => (V, V128),
        0xab..=0xad => (VI, V128),
        0xae | 0xb1 | 0xb5..=0xba | 0xbc..=0xbf => (VV, V128),
        0xc0 | 0xc1 => (V, V128),
        0xc3 | 0xc4 => (V, I32),
        0xc7..=0xca => (V, V128),
        0xcb..=0xcd => (VI, V128),
        0xce | 0xd1 | 0xd5..=0xdf => (VV, V128),
        0xe0 | 0xe1 | 0xe3 => (V, V128),
        0xe4..=0xeb => (VV, V128),
        0xec | 0xed | 0xef => (V, V128),
        0xf0..=0xf7 => (VV, V128),
        0xf8..=0xff => (V, V128),
        0x100 => (VV, V128),
        0x101..=0x104 => (V, V128),
        0x105..=0x10c => (VVV, V128),
        0x10d..=0x112 => (VV, V128),
        0x113 => (VVV, V128),
        _ => return None,
    })
}
