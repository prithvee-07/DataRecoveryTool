//! PNG structural validator. **Owner: Task 3.**
//!
//! Validates PNG structure only: the 8-byte signature, chunk bounds and CRCs,
//! IHDR first (13-byte data), at least one IDAT, and a zero-length IEND.
//! Structural validation can still admit files that fail to render; it never
//! decodes pixel data (`SECURITY.md`: do not execute or decode recovered bytes).

use crate::error::Result;
use crate::format::reader::Cursor;
use crate::format::{Validation, Validator};
use crate::source::Source;
use crate::types::Format;

/// The 8-byte PNG signature.
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

/// Validates PNG candidates.
pub struct PngValidator;

impl Validator for PngValidator {
    fn format(&self) -> Format {
        Format::Png
    }

    fn validate(&self, source: &Source, offset: u64, max_len: u64) -> Result<Validation> {
        validate_png(source, offset, max_len)
    }
}

fn validate_png(source: &Source, offset: u64, max_len: u64) -> Result<Validation> {
    use crate::format::RejectReason::*;

    let mut cursor = Cursor::new(source, offset, max_len);

    match cursor.read_exact_n::<8>()? {
        Some(sig) if sig == PNG_SIGNATURE => {}
        Some(_) => return Ok(Validation::Rejected(Signature)),
        None => return Ok(Validation::Rejected(Signature)),
    }

    let mut first_chunk = true;
    let mut seen_idat = false;

    loop {
        // Chunk header: 4-byte big-endian length + 4-byte type.
        let header = match cursor.read_exact_n::<8>()? {
            Some(header) => header,
            None => return Ok(Validation::Rejected(cursor.exhaustion_reason())),
        };
        let length = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as u64;
        let ctype = [header[4], header[5], header[6], header[7]];

        // Chunk type bytes must be ASCII letters.
        if !ctype.iter().all(u8::is_ascii_alphabetic) {
            return Ok(Validation::Rejected(BadStructure));
        }

        if first_chunk {
            if &ctype != b"IHDR" {
                return Ok(Validation::Rejected(MissingRequiredSegment));
            }
            if length != 13 {
                return Ok(Validation::Rejected(BadStructure));
            }
            first_chunk = false;
        }

        // CRC covers the chunk type followed by the chunk data.
        let mut crc = Crc32::new();
        crc.update(&ctype);
        if !cursor.consume(length, |block| crc.update(block))? {
            return Ok(Validation::Rejected(cursor.exhaustion_reason()));
        }
        let stored = match cursor.read_exact_n::<4>()? {
            Some(stored) => stored,
            None => return Ok(Validation::Rejected(cursor.exhaustion_reason())),
        };
        if crc.finish() != u32::from_be_bytes(stored) {
            return Ok(Validation::Rejected(BadCrc));
        }

        match &ctype {
            b"IDAT" => seen_idat = true,
            b"IEND" => {
                if length != 0 {
                    return Ok(Validation::Rejected(BadTerminator));
                }
                if !seen_idat {
                    return Ok(Validation::Rejected(MissingRequiredSegment));
                }
                return Ok(Validation::Valid {
                    length: cursor.consumed(),
                });
            }
            _ => {}
        }
        // Each iteration consumes at least 12 bytes, so progress is guaranteed.
    }
}

/// CRC-32 (ISO 3309 / zlib), as used for PNG chunk CRCs.
struct Crc32 {
    value: u32,
}

impl Crc32 {
    fn new() -> Self {
        Crc32 { value: 0xffff_ffff }
    }

    fn update(&mut self, data: &[u8]) {
        let mut value = self.value;
        for &byte in data {
            let index = ((value ^ u32::from(byte)) & 0xff) as usize;
            value = CRC_TABLE[index] ^ (value >> 8);
        }
        self.value = value;
    }

    fn finish(self) -> u32 {
        self.value ^ 0xffff_ffff
    }
}

const CRC_TABLE: [u32; 256] = build_crc_table();

const fn build_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut n = 0usize;
    while n < 256 {
        let mut c = n as u32;
        let mut k = 0;
        while k < 8 {
            if c & 1 == 1 {
                c = 0xedb8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            k += 1;
        }
        table[n] = c;
        n += 1;
    }
    table
}

/// Compute a PNG chunk CRC (over `ctype` then `data`) as 4 big-endian bytes.
/// Test-only helper shared with fixtures in other modules.
#[cfg(test)]
pub(crate) fn chunk_crc(ctype: &[u8; 4], data: &[u8]) -> [u8; 4] {
    let mut crc = Crc32::new();
    crc.update(ctype);
    crc.update(data);
    crc.finish().to_be_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::RejectReason;
    use crate::source::test_support::image_source;

    /// A chunk as (4-byte type, data). CRC is computed on assembly.
    fn chunk(ctype: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(ctype);
        out.extend_from_slice(data);
        let mut crc = Crc32::new();
        crc.update(ctype);
        crc.update(data);
        out.extend_from_slice(&crc.finish().to_be_bytes());
        out
    }

    fn valid_png() -> Vec<u8> {
        let mut png = PNG_SIGNATURE.to_vec();
        png.extend(chunk(b"IHDR", &[0u8; 13]));
        png.extend(chunk(b"IDAT", &[1, 2, 3, 4]));
        png.extend(chunk(b"IEND", &[]));
        png
    }

    fn validate(bytes: &[u8], max_len: u64) -> Validation {
        let (src, _keep) = image_source(bytes);
        validate_png(&src, 0, max_len).unwrap()
    }

    #[test]
    fn crc32_matches_standard_check_value() {
        let mut crc = Crc32::new();
        crc.update(b"123456789");
        assert_eq!(crc.finish(), 0xcbf4_3926);
    }

    #[test]
    fn accepts_a_valid_png_and_reports_its_length() {
        let png = valid_png();
        let len = png.len() as u64;
        assert_eq!(validate(&png, 1 << 20), Validation::Valid { length: len });
    }

    #[test]
    fn length_stops_at_iend_ignoring_trailing_bytes() {
        let png = valid_png();
        let expected = png.len() as u64;
        let mut with_trailer = png;
        with_trailer.extend_from_slice(&[0xffu8; 32]);
        assert_eq!(
            validate(&with_trailer, 1 << 20),
            Validation::Valid { length: expected }
        );
    }

    #[test]
    fn rejects_bad_signature() {
        let mut png = valid_png();
        png[1] = b'X';
        assert_eq!(
            validate(&png, 1 << 20),
            Validation::Rejected(RejectReason::Signature)
        );
    }

    #[test]
    fn rejects_when_first_chunk_is_not_ihdr() {
        let mut png = PNG_SIGNATURE.to_vec();
        png.extend(chunk(b"IDAT", &[1, 2, 3]));
        png.extend(chunk(b"IEND", &[]));
        assert_eq!(
            validate(&png, 1 << 20),
            Validation::Rejected(RejectReason::MissingRequiredSegment)
        );
    }

    #[test]
    fn rejects_wrong_ihdr_length() {
        let mut png = PNG_SIGNATURE.to_vec();
        png.extend(chunk(b"IHDR", &[0u8; 12])); // should be 13
        png.extend(chunk(b"IDAT", &[1]));
        png.extend(chunk(b"IEND", &[]));
        assert_eq!(
            validate(&png, 1 << 20),
            Validation::Rejected(RejectReason::BadStructure)
        );
    }

    #[test]
    fn rejects_bad_crc() {
        let mut png = valid_png();
        // Corrupt a byte inside the IDAT data without fixing its CRC.
        let idat_data_pos = PNG_SIGNATURE.len() + (4 + 4 + 13 + 4) + 4 + 4;
        png[idat_data_pos] ^= 0xff;
        assert_eq!(
            validate(&png, 1 << 20),
            Validation::Rejected(RejectReason::BadCrc)
        );
    }

    #[test]
    fn rejects_missing_idat() {
        let mut png = PNG_SIGNATURE.to_vec();
        png.extend(chunk(b"IHDR", &[0u8; 13]));
        png.extend(chunk(b"IEND", &[]));
        assert_eq!(
            validate(&png, 1 << 20),
            Validation::Rejected(RejectReason::MissingRequiredSegment)
        );
    }

    #[test]
    fn rejects_nonzero_iend() {
        let mut png = PNG_SIGNATURE.to_vec();
        png.extend(chunk(b"IHDR", &[0u8; 13]));
        png.extend(chunk(b"IDAT", &[9]));
        png.extend(chunk(b"IEND", &[0])); // IEND must be empty
        assert_eq!(
            validate(&png, 1 << 20),
            Validation::Rejected(RejectReason::BadTerminator)
        );
    }

    #[test]
    fn rejects_truncated_candidate() {
        let png = valid_png();
        let truncated = &png[..png.len() - 6]; // cut into the IEND chunk
        assert_eq!(
            validate(truncated, 1 << 20),
            Validation::Rejected(RejectReason::Truncated)
        );
    }

    #[test]
    fn reports_oversized_when_structure_exceeds_max_len() {
        let png = valid_png();
        // Cap below the IEND so the length limit is the binding constraint.
        assert_eq!(
            validate(&png, 20),
            Validation::Rejected(RejectReason::Oversized)
        );
    }
}
