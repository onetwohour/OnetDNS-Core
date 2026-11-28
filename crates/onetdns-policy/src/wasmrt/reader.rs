//! Byte reader for the binary format. LEB128 integers are checked for length and for unused bits,
//! which the format requires to be zero or a sign extension.

use super::Error;

pub(crate) struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }

    pub(crate) fn done(&self) -> bool {
        self.pos >= self.data.len()
    }

    pub(crate) fn byte(&mut self) -> Result<u8, Error> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| Error::malformed("unexpected end"))?;
        self.pos += 1;
        Ok(b)
    }

    pub(crate) fn peek(&self) -> Result<u8, Error> {
        self.data
            .get(self.pos)
            .copied()
            .ok_or_else(|| Error::malformed("unexpected end"))
    }

    pub(crate) fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| Error::malformed("unexpected end"))?;
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn unsigned(&mut self, bits: u32) -> Result<u64, Error> {
        let mut result = 0u64;
        let mut shift = 0u32;
        loop {
            let b = self.byte()?;
            let room = bits - shift;
            if room < 7 {
                if b & 0x80 != 0 {
                    return Err(Error::malformed("integer representation too long"));
                }
                if u64::from(b) >> room != 0 {
                    return Err(Error::malformed("integer too large"));
                }
            }
            result |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
        }
    }

    fn signed(&mut self, bits: u32) -> Result<i64, Error> {
        let mut result = 0i64;
        let mut shift = 0u32;
        loop {
            let b = self.byte()?;
            let room = bits - shift;
            if room < 7 {
                if b & 0x80 != 0 {
                    return Err(Error::malformed("integer representation too long"));
                }
                // The bits past the value must all repeat its sign bit.
                let rest = (b as i8) << 1 >> room;
                let sign = ((b >> (room - 1)) & 1) as i8;
                if rest != -sign {
                    return Err(Error::malformed("integer too large"));
                }
            }
            result |= i64::from(b & 0x7f) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && b & 0x40 != 0 {
                    result |= -1i64 << shift;
                }
                return Ok(result);
            }
        }
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Error> {
        Ok(self.unsigned(32)? as u32)
    }

    pub(crate) fn u64(&mut self) -> Result<u64, Error> {
        self.unsigned(64)
    }

    pub(crate) fn s32(&mut self) -> Result<i32, Error> {
        Ok(self.signed(32)? as i32)
    }

    pub(crate) fn s33(&mut self) -> Result<i64, Error> {
        self.signed(33)
    }

    pub(crate) fn s64(&mut self) -> Result<i64, Error> {
        self.signed(64)
    }

    pub(crate) fn f32(&mut self) -> Result<u32, Error> {
        let b = self.bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(crate) fn f64(&mut self) -> Result<u64, Error> {
        let b = self.bytes(8)?;
        Ok(u64::from_le_bytes(b.try_into().expect("8 bytes")))
    }

    pub(crate) fn v128(&mut self) -> Result<u128, Error> {
        let b = self.bytes(16)?;
        Ok(u128::from_le_bytes(b.try_into().expect("16 bytes")))
    }

    pub(crate) fn name(&mut self) -> Result<String, Error> {
        let n = self.u32()? as usize;
        let bytes = self.bytes(n)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| Error::malformed("malformed UTF-8 encoding"))
    }

    /// A vector length that cannot exceed `max`; a larger count would only make the caller
    /// allocate for elements the input cannot hold.
    pub(crate) fn count(&mut self, max: u32, what: &str) -> Result<u32, Error> {
        let n = self.u32()?;
        if n > max {
            return Err(Error::limit(format!("too many {what}")));
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leb128_rejects_overlong_and_oversized_encodings() {
        assert_eq!(
            Reader::new(&[0xff, 0xff, 0xff, 0xff, 0x0f]).u32().unwrap(),
            u32::MAX
        );
        assert!(Reader::new(&[0xff, 0xff, 0xff, 0xff, 0x1f]).u32().is_err());
        assert!(Reader::new(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00])
            .u32()
            .is_err());
        assert_eq!(
            Reader::new(&[0x80, 0x80, 0x80, 0x80, 0x00]).u32().unwrap(),
            0
        );
        assert_eq!(Reader::new(&[0x7f]).s32().unwrap(), -1);
        assert_eq!(
            Reader::new(&[0xff, 0xff, 0xff, 0xff, 0x7f]).s32().unwrap(),
            -1
        );
        assert!(Reader::new(&[0xff, 0xff, 0xff, 0xff, 0x4f]).s32().is_err());
        assert_eq!(
            Reader::new(&[0x80, 0x80, 0x80, 0x80, 0x78]).s32().unwrap(),
            i32::MIN
        );
        assert!(Reader::new(&[0x80, 0x80, 0x80, 0x80, 0x70]).s32().is_err());
        assert_eq!(
            Reader::new(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f])
                .s64()
                .unwrap(),
            i64::MIN
        );
        assert!(
            Reader::new(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01])
                .s64()
                .is_err()
        );
        assert_eq!(
            Reader::new(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01])
                .u64()
                .unwrap(),
            u64::MAX
        );
        assert!(
            Reader::new(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x03])
                .u64()
                .is_err()
        );
    }
}
