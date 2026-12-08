//! The GC instructions (prefix 0xFB): structs, arrays, casts and `i31` references.

use super::{mismatch, ref_of, Compiler, Fixup};
use crate::wasmrt::op::{Cast, Extend, Op};
use crate::wasmrt::types::{self, HeapType, RefType, StorageType, ValType};
use crate::wasmrt::Error;

use ValType::I32;

const MAX_ARRAY_NEW_FIXED: u32 = 10_000;

impl Compiler<'_, '_, '_> {
    fn cast_type(&mut self, nullable: bool) -> Result<Cast, Error> {
        let heap = self.heap_type()?;
        Ok(Cast { nullable, heap })
    }

    fn cast_operand(&mut self, to: Cast) -> Result<(), Error> {
        let top = types::top(self.types(), to.heap);
        self.pop_expect(ref_of(true, top))?;
        Ok(())
    }

    pub(super) fn gc(&mut self) -> Result<(), Error> {
        let sub = self.r.u32()?;
        if self.constant.is_some() && !matches!(sub, 0 | 1 | 6 | 7 | 8 | 26 | 27 | 28) {
            return Err(Error::invalid("constant expression required"));
        }
        match sub {
            0..=5 => self.structs(sub)?,
            6..=8 | 11..=17 => self.arrays(sub)?,
            9 | 10 | 18 | 19 => self.array_segments(sub)?,
            20..=25 => self.casts(sub)?,
            26..=30 => self.conversions(sub)?,
            _ => return Err(Error::malformed("illegal opcode")),
        }
        Ok(())
    }

    fn structs(&mut self, sub: u32) -> Result<(), Error> {
        match sub {
            0 | 1 => {
                let ty = self.type_index()?;
                let fields = self.struct_fields(ty)?;
                if sub == 0 {
                    let ts: Vec<ValType> = fields.iter().map(|f| f.storage.unpacked()).collect();
                    self.pop_vals(&ts)?;
                    self.emit(Op::StructNew(ty));
                } else {
                    if fields
                        .iter()
                        .any(|f| !f.storage.unpacked().is_defaultable())
                    {
                        return Err(Error::invalid("type mismatch: field is not defaultable"));
                    }
                    self.emit(Op::StructNewDefault(ty));
                }
                let t = self.def_ref(ty, false)?;
                self.push(t);
            }
            2..=4 => {
                let ty = self.type_index()?;
                let field = self.r.u32()?;
                let fields = self.struct_fields(ty)?;
                let f = *fields
                    .get(field as usize)
                    .ok_or_else(|| Error::invalid("unknown field"))?;
                let ext = extend_for(sub - 2, f.storage)?;
                let t = self.def_ref(ty, true)?;
                self.pop_expect(t)?;
                self.push(f.storage.unpacked());
                self.emit(Op::StructGet { ty, field, ext });
            }
            5 => {
                let ty = self.type_index()?;
                let field = self.r.u32()?;
                let fields = self.struct_fields(ty)?;
                let f = *fields
                    .get(field as usize)
                    .ok_or_else(|| Error::invalid("unknown field"))?;
                if !f.mutable {
                    return Err(Error::invalid("field is immutable"));
                }
                self.pop_expect(f.storage.unpacked())?;
                let t = self.def_ref(ty, true)?;
                self.pop_expect(t)?;
                self.emit(Op::StructSet { ty, field });
            }
            _ => return Err(Error::malformed("illegal opcode")),
        }
        Ok(())
    }

    /// Array instructions other than those on data and element segments.
    fn arrays(&mut self, sub: u32) -> Result<(), Error> {
        match sub {
            6 | 7 => {
                let ty = self.type_index()?;
                let elem = self.array_elem(ty)?;
                self.pop_expect(I32)?;
                if sub == 6 {
                    self.pop_expect(elem.storage.unpacked())?;
                    self.emit(Op::ArrayNew(ty));
                } else {
                    if !elem.storage.unpacked().is_defaultable() {
                        return Err(Error::invalid("type mismatch: element is not defaultable"));
                    }
                    self.emit(Op::ArrayNewDefault(ty));
                }
                let t = self.def_ref(ty, false)?;
                self.push(t);
            }
            8 => {
                let ty = self.type_index()?;
                let len = self.r.u32()?;
                if len > MAX_ARRAY_NEW_FIXED {
                    return Err(Error::limit("array.new_fixed is too long"));
                }
                let elem = self.array_elem(ty)?;
                for _ in 0..len {
                    self.pop_expect(elem.storage.unpacked())?;
                }
                let t = self.def_ref(ty, false)?;
                self.push(t);
                self.emit(Op::ArrayNewFixed { ty, len });
            }
            11..=13 => {
                let ty = self.type_index()?;
                let elem = self.array_elem(ty)?;
                let ext = extend_for(sub - 11, elem.storage)?;
                self.pop_expect(I32)?;
                let t = self.def_ref(ty, true)?;
                self.pop_expect(t)?;
                self.push(elem.storage.unpacked());
                self.emit(Op::ArrayGet(ext));
            }
            14 => {
                let ty = self.type_index()?;
                let elem = self.array_elem(ty)?;
                if !elem.mutable {
                    return Err(Error::invalid("array is immutable"));
                }
                self.pop_expect(elem.storage.unpacked())?;
                self.pop_expect(I32)?;
                let t = self.def_ref(ty, true)?;
                self.pop_expect(t)?;
                self.emit(Op::ArraySet);
            }
            15 => {
                self.pop_expect(ref_of(true, HeapType::Array))?;
                self.push(I32);
                self.emit(Op::ArrayLen);
            }
            16 => {
                let ty = self.type_index()?;
                let elem = self.array_elem(ty)?;
                if !elem.mutable {
                    return Err(Error::invalid("array is immutable"));
                }
                self.pop_expect(I32)?;
                self.pop_expect(elem.storage.unpacked())?;
                self.pop_expect(I32)?;
                let t = self.def_ref(ty, true)?;
                self.pop_expect(t)?;
                self.emit(Op::ArrayFill);
            }
            17 => {
                let dst = self.type_index()?;
                let src = self.type_index()?;
                let de = self.array_elem(dst)?;
                let se = self.array_elem(src)?;
                if !de.mutable {
                    return Err(Error::invalid("array is immutable"));
                }
                let ok = match (se.storage, de.storage) {
                    (StorageType::Val(s), StorageType::Val(d)) => self.sub(s, d),
                    (s, d) => s == d,
                };
                if !ok {
                    return Err(mismatch());
                }
                self.pop_expect(I32)?;
                self.pop_expect(I32)?;
                let st = self.def_ref(src, true)?;
                self.pop_expect(st)?;
                self.pop_expect(I32)?;
                let dt = self.def_ref(dst, true)?;
                self.pop_expect(dt)?;
                self.emit(Op::ArrayCopy);
            }
            _ => return Err(Error::malformed("illegal opcode")),
        }
        Ok(())
    }

    /// `array.new_data`, `array.new_elem`, `array.init_data` and `array.init_elem`.
    fn array_segments(&mut self, sub: u32) -> Result<(), Error> {
        match sub {
            9 | 18 => {
                let ty = self.type_index()?;
                let data = self.r.u32()?;
                let elem = self.array_elem(ty)?;
                if matches!(elem.storage.unpacked(), ValType::Ref(_)) {
                    return Err(Error::invalid("array type is not numeric or vector"));
                }
                self.ctx.data(data)?;
                self.pop_expect(I32)?;
                self.pop_expect(I32)?;
                if sub == 9 {
                    let t = self.def_ref(ty, false)?;
                    self.push(t);
                    self.emit(Op::ArrayNewData { ty, data });
                } else {
                    if !elem.mutable {
                        return Err(Error::invalid("array is immutable"));
                    }
                    self.pop_expect(I32)?;
                    let t = self.def_ref(ty, true)?;
                    self.pop_expect(t)?;
                    self.emit(Op::ArrayInitData(data));
                }
            }
            10 | 19 => {
                let ty = self.type_index()?;
                let e = self.r.u32()?;
                let elem = self.array_elem(ty)?;
                let seg = self.ctx.elem(e)?;
                if !self.sub(ValType::Ref(seg), elem.storage.unpacked()) || elem.storage.is_packed()
                {
                    return Err(mismatch());
                }
                self.pop_expect(I32)?;
                self.pop_expect(I32)?;
                if sub == 10 {
                    let t = self.def_ref(ty, false)?;
                    self.push(t);
                    self.emit(Op::ArrayNewElem { ty, elem: e });
                } else {
                    if !elem.mutable {
                        return Err(Error::invalid("array is immutable"));
                    }
                    self.pop_expect(I32)?;
                    let t = self.def_ref(ty, true)?;
                    self.pop_expect(t)?;
                    self.emit(Op::ArrayInitElem(e));
                }
            }
            _ => return Err(Error::malformed("illegal opcode")),
        }
        Ok(())
    }

    /// `ref.test`, `ref.cast`, `br_on_cast` and `br_on_cast_fail`.
    fn casts(&mut self, sub: u32) -> Result<(), Error> {
        match sub {
            20..=23 => {
                let to = self.cast_type(sub == 21 || sub == 23)?;
                self.cast_operand(to)?;
                if sub <= 21 {
                    self.push(I32);
                    self.emit(Op::RefTest(to));
                } else {
                    self.push(ref_of(to.nullable, to.heap));
                    self.emit(Op::RefCast(to));
                }
            }
            24 | 25 => {
                let flags = self.r.byte()?;
                if flags > 3 {
                    return Err(Error::malformed("malformed cast flags"));
                }
                let depth = self.r.u32()?;
                let h1 = self.heap_type()?;
                let h2 = self.heap_type()?;
                let rt1 = RefType {
                    nullable: flags & 1 != 0,
                    heap: h1,
                };
                let rt2 = RefType {
                    nullable: flags & 2 != 0,
                    heap: h2,
                };
                if !types::ref_sub(self.types(), rt2, rt1) {
                    return Err(mismatch());
                }
                let diff = RefType {
                    nullable: rt1.nullable && !rt2.nullable,
                    heap: rt1.heap,
                };
                let (taken, fallthrough) = if sub == 24 { (rt2, diff) } else { (diff, rt2) };
                self.pop_expect(ValType::Ref(rt1))?;
                self.push(ValType::Ref(taken));
                let types = self.label_types(depth)?;
                if types.is_empty() {
                    return Err(mismatch());
                }
                self.pop_vals(&types)?;
                self.push_vals(&types[..types.len() - 1]);
                self.push(ValType::Ref(fallthrough));
                let at = self.ops.len();
                let target = self.target(depth, Fixup::Op(at))?;
                let cast = Cast {
                    nullable: rt2.nullable,
                    heap: rt2.heap,
                };
                self.emit(if sub == 24 {
                    Op::BrOnCast(target, cast)
                } else {
                    Op::BrOnCastFail(target, cast)
                });
            }
            _ => return Err(Error::malformed("illegal opcode")),
        }
        Ok(())
    }

    /// `any.convert_extern`, `extern.convert_any` and the `i31` instructions.
    fn conversions(&mut self, sub: u32) -> Result<(), Error> {
        match sub {
            26 | 27 => {
                let (from, to, op) = if sub == 26 {
                    (HeapType::Extern, HeapType::Any, Op::AnyConvertExtern)
                } else {
                    (HeapType::Any, HeapType::Extern, Op::ExternConvertAny)
                };
                let r = self.pop_expect(ref_of(true, from))?;
                let nullable = match r {
                    Some(ValType::Ref(r)) => r.nullable,
                    _ => false,
                };
                self.push(ref_of(nullable, to));
                self.emit(op);
            }
            28 => {
                self.pop_expect(I32)?;
                self.push(ref_of(false, HeapType::I31));
                self.emit(Op::RefI31);
            }
            29 | 30 => {
                self.pop_expect(ref_of(true, HeapType::I31))?;
                self.push(I32);
                self.emit(Op::I31Get(if sub == 29 {
                    Extend::Signed
                } else {
                    Extend::Unsigned
                }));
            }
            _ => return Err(Error::malformed("illegal opcode")),
        }
        Ok(())
    }
}

fn extend_for(variant: u32, storage: StorageType) -> Result<Extend, Error> {
    match (variant, storage.is_packed()) {
        (0, false) => Ok(Extend::None),
        (1, true) => Ok(Extend::Signed),
        (2, true) => Ok(Extend::Unsigned),
        _ => Err(Error::invalid(
            "type mismatch: packed field needs a signed or unsigned read",
        )),
    }
}
