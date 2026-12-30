//! The source of every entry, stored as narrow as the values allow.

use std::mem::size_of;

use super::codec::{read_u32, read_u32_vec, reserved_vec, DecodeInput};

pub(super) const SOURCE_EMPTY: u8 = 0;
const SOURCE_UNIFORM: u8 = 1;
const SOURCE_U8: u8 = 2;
const SOURCE_U16: u8 = 3;
const SOURCE_U32: u8 = 4;

#[derive(Debug, Default)]
/// The representation is chosen to fit the value range. Most sets have only a few sources or just
/// one; always using 4 bytes would waste memory in proportion to the entry count.
pub(crate) enum SourceTable {
    #[default]
    Empty,
    Uniform {
        value: u32,
        len: u32,
    },
    U8(Box<[u8]>),
    U16(Box<[u16]>),
    Dense(Box<[u32]>),
}

impl SourceTable {
    /// `len` is below `u32::MAX`, as every name count is.
    pub(crate) fn uniform(value: u32, len: usize) -> Self {
        if len == 0 {
            return Self::Empty;
        }
        Self::Uniform {
            value,
            len: len as u32,
        }
    }

    /// Picks the smallest representation for the value range.
    pub(crate) fn from_vec(values: Vec<u32>) -> Self {
        let Some(&value) = values.first() else {
            return Self::Empty;
        };
        if values.iter().all(|candidate| *candidate == value) {
            Self::Uniform {
                value,
                len: values.len() as u32,
            }
        } else if values
            .iter()
            .all(|candidate| *candidate == u32::MAX || *candidate < u8::MAX as u32)
        {
            Self::U8(
                values
                    .into_iter()
                    .map(|candidate| {
                        if candidate == u32::MAX {
                            u8::MAX
                        } else {
                            candidate as u8
                        }
                    })
                    .collect(),
            )
        } else if values
            .iter()
            .all(|candidate| *candidate == u32::MAX || *candidate < u16::MAX as u32)
        {
            Self::U16(
                values
                    .into_iter()
                    .map(|candidate| {
                        if candidate == u32::MAX {
                            u16::MAX
                        } else {
                            candidate as u16
                        }
                    })
                    .collect(),
            )
        } else {
            Self::Dense(values.into_boxed_slice())
        }
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Uniform { len, .. } => *len as usize,
            Self::U8(values) => values.len(),
            Self::U16(values) => values.len(),
            Self::Dense(values) => values.len(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub(super) fn get(&self, index: usize) -> Option<u32> {
        match self {
            Self::Empty => None,
            Self::Uniform { value, len } if index < *len as usize => Some(*value),
            Self::Uniform { .. } => None,
            Self::U8(values) => values.get(index).map(|value| {
                if *value == u8::MAX {
                    u32::MAX
                } else {
                    u32::from(*value)
                }
            }),
            Self::U16(values) => values.get(index).map(|value| {
                if *value == u16::MAX {
                    u32::MAX
                } else {
                    u32::from(*value)
                }
            }),
            Self::Dense(values) => values.get(index).copied(),
        }
    }

    pub(super) fn storage_bytes(&self) -> usize {
        match self {
            Self::U8(values) => std::mem::size_of_val(&**values),
            Self::U16(values) => std::mem::size_of_val(&**values),
            Self::Dense(values) => std::mem::size_of_val(&**values),
            Self::Empty | Self::Uniform { .. } => 0,
        }
    }

    pub(super) fn wire_kind(&self) -> u8 {
        match self {
            Self::Empty => SOURCE_EMPTY,
            Self::Uniform { .. } => SOURCE_UNIFORM,
            Self::U8(_) => SOURCE_U8,
            Self::U16(_) => SOURCE_U16,
            Self::Dense(_) => SOURCE_U32,
        }
    }

    pub(super) fn wire_len(&self) -> Option<usize> {
        match self {
            Self::Empty => Some(0),
            Self::Uniform { .. } => Some(size_of::<u32>()),
            Self::U8(values) => Some(values.len()),
            Self::U16(values) => values.len().checked_mul(size_of::<u16>()),
            Self::Dense(values) => values.len().checked_mul(size_of::<u32>()),
        }
    }

    pub(super) fn encode_payload_chunks(&self, output: &mut impl FnMut(&[u8])) {
        match self {
            Self::Empty => {}
            Self::Uniform { value, .. } => output(&value.to_le_bytes()),
            Self::U8(values) => output(values),
            Self::U16(values) => {
                for value in values {
                    output(&value.to_le_bytes());
                }
            }
            Self::Dense(values) => {
                for value in values {
                    output(&value.to_le_bytes());
                }
            }
        }
    }
}

/// Collects one source per name in order, keeping a single value until a second one appears.
pub(crate) struct SourceTableBuilder {
    capacity: usize,
    uniform: Option<(u32, usize)>,
    dense: Vec<u32>,
}

impl SourceTableBuilder {
    /// `capacity` is the most names that will be pushed.
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity,
            uniform: None,
            dense: Vec::new(),
        }
    }

    pub(crate) fn push(&mut self, source: u32) {
        match self.uniform {
            None => self.uniform = Some((source, 1)),
            Some((value, count)) if self.dense.is_empty() && value == source => {
                self.uniform = Some((value, count + 1));
            }
            Some((value, count)) if self.dense.is_empty() => {
                self.dense.reserve_exact(self.capacity);
                self.dense.resize(count, value);
                self.dense.push(source);
            }
            Some(_) => self.dense.push(source),
        }
    }

    pub(crate) fn finish(self) -> SourceTable {
        match self.uniform {
            None => SourceTable::Empty,
            Some((value, len)) if self.dense.is_empty() => SourceTable::uniform(value, len),
            Some(_) => SourceTable::from_vec(self.dense),
        }
    }
}

/// Rejects unknown or nonminimal representations.
pub(super) fn decode_source_table(
    input: &mut impl DecodeInput,
    len: usize,
    kind: u8,
    error: &'static str,
) -> Result<SourceTable, &'static str> {
    match kind {
        SOURCE_UNIFORM => Ok(SourceTable::Uniform {
            value: read_u32(input)?,
            len: len as u32,
        }),
        SOURCE_U8 => {
            let values = input.take_vec(len, error)?;
            if values.windows(2).all(|pair| pair[0] == pair[1]) {
                return Err("Source array is not in minimal-width uniform form");
            }
            Ok(SourceTable::U8(values.into_boxed_slice()))
        }
        SOURCE_U16 => {
            let mut values = reserved_vec(len, error)?;
            let mut first = None;
            let mut uniform = true;
            let mut needs_u16 = false;
            for _ in 0..len {
                let bytes = input.take(2)?;
                let value = u16::from_le_bytes([bytes[0], bytes[1]]);
                uniform &= first.is_none_or(|candidate| candidate == value);
                first.get_or_insert(value);
                needs_u16 |= value != u16::MAX && value >= u8::MAX as u16;
                values.push(value);
            }
            if uniform || !needs_u16 {
                return Err("Source array is not in minimal-width u16 form");
            }
            Ok(SourceTable::U16(values.into_boxed_slice()))
        }
        SOURCE_U32 => {
            let values = read_u32_vec(input, len, error)?;
            let first = values[0];
            let uniform = values.iter().all(|value| *value == first);
            let needs_u32 = values
                .iter()
                .any(|value| *value != u32::MAX && *value >= u16::MAX as u32);
            if uniform || !needs_u32 {
                return Err("Source array is not in minimal-width u32 form");
            }
            Ok(SourceTable::Dense(values.into_boxed_slice()))
        }
        _ => Err("Invalid compact map source format tag"),
    }
}

pub(super) fn source_wire_len(kind: u8, len: usize) -> Result<usize, &'static str> {
    if len == 0 {
        return if kind == SOURCE_EMPTY {
            Ok(0)
        } else {
            Err("Invalid format tag for an empty source array")
        };
    }
    match kind {
        SOURCE_UNIFORM => Ok(size_of::<u32>()),
        SOURCE_U8 => Ok(len),
        SOURCE_U16 => len
            .checked_mul(size_of::<u16>())
            .ok_or("Could not compute compact filter u16 source length"),
        SOURCE_U32 => len
            .checked_mul(size_of::<u32>())
            .ok_or("Could not compute compact filter u32 source length"),
        _ => Err("Invalid compact map source format tag"),
    }
}

#[cfg(test)]
#[path = "../../tests/unit/compact/source.rs"]
mod tests;
