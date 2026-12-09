//! Strict CBOR subset for the tether QR payload (pairing note step 2).
//!
//! Rules, all enforced on decode: definite lengths only, tags are
//! forbidden everywhere, floats and simple values never appear, integer
//! and length arguments must use minimal-length encoding, duplicate and
//! unknown map keys are rejected, missing keys are rejected, and
//! trailing bytes are rejected. The encoder always emits canonical RFC
//! 8949 form (keys sorted by encoded bytes, minimal arguments).

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborError {
    /// Input ran out mid-item.
    Truncated,
    /// Bytes remain after the top-level item.
    TrailingBytes,
    /// Additional info 31 (indefinite length) is forbidden.
    IndefiniteLength,
    /// Major type 6 (tag) is forbidden.
    TagForbidden,
    /// Major type 7 (float or simple value) is forbidden.
    FloatForbidden,
    /// An argument is longer than the value requires.
    NonMinimalInt,
    /// The value needs a wider argument than the schema allows.
    IntegerTooLarge,
    /// A string carried a length outside its bounds.
    LengthOutOfBounds,
    /// Text was not valid UTF-8.
    InvalidUtf8,
    /// A map carried the same key twice.
    DuplicateKey(&'static str),
    /// A map carried a key outside the schema.
    UnknownKey(String),
    /// A required key was absent.
    MissingKey(&'static str),
    /// An item had the wrong CBOR major type for its key.
    WrongType(&'static str),
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CborError::Truncated => write!(f, "cbor input truncated"),
            CborError::TrailingBytes => write!(f, "trailing bytes after cbor item"),
            CborError::IndefiniteLength => write!(f, "indefinite lengths are not accepted"),
            CborError::TagForbidden => write!(f, "cbor tags are not accepted"),
            CborError::FloatForbidden => write!(f, "floats are not accepted"),
            CborError::NonMinimalInt => write!(f, "argument encoding is not minimal"),
            CborError::IntegerTooLarge => write!(f, "integer exceeds the schema width"),
            CborError::LengthOutOfBounds => write!(f, "string length out of bounds"),
            CborError::InvalidUtf8 => write!(f, "text is not valid utf-8"),
            CborError::DuplicateKey(k) => write!(f, "duplicate key {k}"),
            CborError::UnknownKey(k) => write!(f, "unknown key {k}"),
            CborError::MissingKey(k) => write!(f, "missing key {k}"),
            CborError::WrongType(k) => write!(f, "wrong type for key {k}"),
        }
    }
}

impl std::error::Error for CborError {}

pub(crate) struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CborError> {
        let end = self.pos.checked_add(n).ok_or(CborError::Truncated)?;
        if end > self.input.len() {
            return Err(CborError::Truncated);
        }
        let slice = &self.input[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn byte(&mut self) -> Result<u8, CborError> {
        Ok(self.take(1)?[0])
    }

    /// Reads one head byte. Tags and floats/simple values are rejected
    /// here so nothing downstream can meet them.
    pub(crate) fn head(&mut self) -> Result<(u8, u8), CborError> {
        let b = self.byte()?;
        let major = b >> 5;
        let info = b & 0x1f;
        match major {
            6 => Err(CborError::TagForbidden),
            7 => Err(CborError::FloatForbidden),
            _ if info == 31 => Err(CborError::IndefiniteLength),
            _ => Ok((major, info)),
        }
    }

    /// Reads a definite-length argument with the minimal-length rule.
    /// `info` 0..=23 carries the value; 24..=27 read 1/2/4/8 bytes.
    fn argument(&mut self, info: u8) -> Result<u64, CborError> {
        let v = match info {
            0..=23 => u64::from(info),
            24 => u64::from(self.byte()?),
            25 => {
                let raw = self.take(2)?;
                u64::from(u16::from_be_bytes([raw[0], raw[1]]))
            }
            26 => {
                let raw = self.take(4)?;
                u64::from(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
            }
            27 => {
                let raw = self.take(8)?;
                u64::from_be_bytes([
                    raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                ])
            }
            _ => return Err(CborError::IndefiniteLength),
        };
        // An argument wider than the value requires is non-canonical.
        let minimal = match info {
            0..=23 => true,
            24 => v >= 24,
            25 => v >= 256,
            26 => v >= 65_536,
            _ => v > u64::from(u32::MAX),
        };
        if minimal {
            Ok(v)
        } else {
            Err(CborError::NonMinimalInt)
        }
    }

    fn uint(&mut self) -> Result<u64, CborError> {
        let (major, info) = self.head()?;
        if major != 0 {
            return Err(CborError::WrongType("unsigned integer"));
        }
        self.argument(info)
    }

    pub(crate) fn uint_value(&mut self) -> Result<u64, CborError> {
        self.uint()
    }

    /// Reads a definite-length string (major 2 or 3) within bounds.
    fn string(&mut self, major: u8, min: usize, max: usize) -> Result<&'a [u8], CborError> {
        let (item_major, info) = self.head()?;
        if item_major != major {
            return Err(CborError::WrongType("string"));
        }
        let len = self.argument(info)?;
        let len = usize::try_from(len).map_err(|_| CborError::LengthOutOfBounds)?;
        if len < min || len > max {
            return Err(CborError::LengthOutOfBounds);
        }
        self.take(len)
    }

    pub(crate) fn bytes(&mut self, min: usize, max: usize) -> Result<&'a [u8], CborError> {
        self.string(2, min, max)
    }

    pub(crate) fn text(&mut self, min: usize, max: usize) -> Result<&'a str, CborError> {
        let raw = self.string(3, min, max)?;
        std::str::from_utf8(raw).map_err(|_| CborError::InvalidUtf8)
    }

    pub(crate) fn map(&mut self) -> Result<usize, CborError> {
        let (major, info) = self.head()?;
        if major != 5 {
            return Err(CborError::WrongType("map"));
        }
        let count = self.argument(info)?;
        usize::try_from(count).map_err(|_| CborError::LengthOutOfBounds)
    }

    pub(crate) fn array(&mut self) -> Result<usize, CborError> {
        let (major, info) = self.head()?;
        if major != 4 {
            return Err(CborError::WrongType("array"));
        }
        let count = self.argument(info)?;
        usize::try_from(count).map_err(|_| CborError::LengthOutOfBounds)
    }

    pub(crate) fn finish(&self) -> Result<(), CborError> {
        if self.pos == self.input.len() {
            Ok(())
        } else {
            Err(CborError::TrailingBytes)
        }
    }
}

/// Emits a CBOR head byte.
fn write_head(out: &mut Vec<u8>, major: u8, info: u8) {
    out.push((major << 5) | info);
}

/// Emits a major-type head with a minimal-length argument.
fn write_len(out: &mut Vec<u8>, major: u8, len: u64) {
    match len {
        0..=23 => write_head(out, major, len as u8),
        24..=255 => {
            write_head(out, major, 24);
            out.push(len as u8);
        }
        256..=65_535 => {
            write_head(out, major, 25);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        65_536..=4_294_967_295 => {
            write_head(out, major, 26);
            out.extend_from_slice(&(len as u32).to_be_bytes());
        }
        _ => {
            write_head(out, major, 27);
            out.extend_from_slice(&len.to_be_bytes());
        }
    }
}

/// Emits a minimal-length unsigned integer.
pub fn write_uint(out: &mut Vec<u8>, value: u64) {
    write_len(out, 0, value);
}

/// Emits a definite-length byte string.
pub fn write_bytes(out: &mut Vec<u8>, value: &[u8]) {
    write_len(out, 2, value.len() as u64);
    out.extend_from_slice(value);
}

/// Emits a definite-length text string.
pub fn write_text(out: &mut Vec<u8>, value: &str) {
    write_len(out, 3, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

/// Emits a definite-length array head.
pub fn write_array_header(out: &mut Vec<u8>, count: usize) {
    write_len(out, 4, count as u64);
}

/// Emits a definite-length map head.
pub fn write_map_header(out: &mut Vec<u8>, count: usize) {
    write_len(out, 5, count as u64);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uint_round_trips_minimally() {
        for v in [
            0u64,
            1,
            23,
            24,
            255,
            256,
            65_535,
            65_536,
            u32::MAX as u64,
            u64::MAX,
        ] {
            let mut out = Vec::new();
            write_uint(&mut out, v);
            let mut r = Reader::new(&out);
            assert_eq!(r.uint().unwrap(), v);
            assert_eq!(r.finish(), Ok(()));
        }
    }

    #[test]
    fn nonminimal_argument_encodings_are_rejected() {
        // 0x18 0x00: one-byte argument carrying 0.
        assert_eq!(
            Reader::new(&[0x18, 0x00]).uint(),
            Err(CborError::NonMinimalInt)
        );
        // 0x19 0x00 0xff: two-byte argument carrying 255.
        assert_eq!(
            Reader::new(&[0x19, 0x00, 0xff]).uint(),
            Err(CborError::NonMinimalInt)
        );
        // A 10-byte string written with a one-byte length argument.
        let mut raw = vec![0x58, 10];
        raw.extend_from_slice(b"0123456789");
        let mut r = Reader::new(&raw);
        assert_eq!(r.bytes(1, 32), Err(CborError::NonMinimalInt));
    }

    #[test]
    fn tags_floats_and_indefinite_are_rejected() {
        // Tag 0 wrapping anything.
        assert_eq!(
            Reader::new(&[0xc0, 0x01]).uint(),
            Err(CborError::TagForbidden)
        );
        // Half-precision float 1.0.
        assert_eq!(
            Reader::new(&[0xf9, 0x3c, 0x00]).uint(),
            Err(CborError::FloatForbidden)
        );
        // Indefinite-length byte string start.
        let mut r = Reader::new(&[0x5f, 0x41, 0x01, 0xff]);
        assert_eq!(r.bytes(1, 8), Err(CborError::IndefiniteLength));
    }

    #[test]
    fn string_bounds_are_enforced() {
        // Two-byte byte string when exactly one is required.
        let mut r = Reader::new(&[0x42, 0x01, 0x02]);
        assert_eq!(r.bytes(1, 1), Err(CborError::LengthOutOfBounds));
        // Empty text when at least one byte is required.
        let mut r = Reader::new(&[0x60]);
        assert_eq!(r.text(1, 8), Err(CborError::LengthOutOfBounds));
    }

    #[test]
    fn truncated_input_is_named() {
        let mut r = Reader::new(&[0x45, 0x01, 0x02]);
        assert_eq!(r.bytes(1, 8), Err(CborError::Truncated));
    }

    #[test]
    fn trailing_bytes_are_named() {
        let mut r = Reader::new(&[0x41, 0x01, 0xff]);
        assert!(r.bytes(1, 8).is_ok());
        assert_eq!(r.finish(), Err(CborError::TrailingBytes));
    }

    #[test]
    fn writers_produce_canonical_bytes() {
        let mut out = Vec::new();
        write_map_header(&mut out, 2);
        // Keys sorted by encoded bytes: "a" then "bb".
        write_text(&mut out, "a");
        write_uint(&mut out, 1);
        write_text(&mut out, "bb");
        write_bytes(&mut out, b"x");
        assert_eq!(out, [0xa2, 0x61, b'a', 0x01, 0x62, b'b', b'b', 0x41, b'x']);
    }

    #[test]
    fn wide_strings_round_trip() {
        let long = "r".repeat(100);
        let mut out = Vec::new();
        write_text(&mut out, &long);
        let mut r = Reader::new(&out);
        assert_eq!(r.text(1, 128).unwrap(), long);
        assert_eq!(r.finish(), Ok(()));
    }
}
