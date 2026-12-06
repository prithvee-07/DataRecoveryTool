//! JPEG structural validator. **Owner: Task 3.**
//!
//! Validates JPEG structure only: starts at SOI, walks marker segments and
//! entropy-coded scan data (handling stuffed `FF 00` bytes and `RSTn` restart
//! markers), requires a frame header (SOF) and a scan header (SOS), and ends at
//! EOI. Structural validation can still admit files that fail to render; it
//! never decodes image data (`SECURITY.md`: do not execute or decode recovered
//! bytes).

use crate::error::Result;
use crate::format::reader::Cursor;
use crate::format::{RejectReason, Validation, Validator};
use crate::source::Source;
use crate::types::Format;

/// Validates JPEG candidates.
pub struct JpegValidator;

impl Validator for JpegValidator {
    fn format(&self) -> Format {
        Format::Jpeg
    }

    fn validate(&self, source: &Source, offset: u64, max_len: u64) -> Result<Validation> {
        validate_jpeg(source, offset, max_len)
    }
}

/// Outcome of reading the next marker from the stream.
enum Marker {
    /// A marker code (the byte after `0xFF`).
    Code(u8),
    /// The stream ended before a complete marker.
    Exhausted,
    /// A byte sequence that is not a valid marker here.
    Bad,
}

fn validate_jpeg(source: &Source, offset: u64, max_len: u64) -> Result<Validation> {
    let mut cursor = Cursor::new(source, offset, max_len);

    // SOI: FF D8.
    match cursor.read_exact_n::<2>()? {
        Some([0xff, 0xd8]) => {}
        _ => return Ok(Validation::Rejected(RejectReason::Signature)),
    }

    let mut seen_sof = false;
    let mut seen_sos = false;

    loop {
        match read_marker(&mut cursor)? {
            Marker::Exhausted => return Ok(Validation::Rejected(cursor.exhaustion_reason())),
            Marker::Bad => return Ok(Validation::Rejected(RejectReason::BadMarker)),
            Marker::Code(code) => match code {
                // EOI: end of image.
                0xd9 => {
                    if !seen_sos {
                        return Ok(Validation::Rejected(RejectReason::MissingRequiredSegment));
                    }
                    return Ok(Validation::Valid {
                        length: cursor.consumed(),
                    });
                }
                // An unexpected second SOI.
                0xd8 => return Ok(Validation::Rejected(RejectReason::BadMarker)),
                // Standalone markers with no payload: TEM and restart markers.
                0x01 | 0xd0..=0xd7 => {}
                // Start of scan: scan header segment, then entropy-coded data.
                0xda => {
                    if !seen_sof {
                        return Ok(Validation::Rejected(RejectReason::MissingRequiredSegment));
                    }
                    match read_length_segment(&mut cursor)? {
                        SegmentOutcome::Ok => {}
                        SegmentOutcome::BadLength => {
                            return Ok(Validation::Rejected(RejectReason::BadStructure))
                        }
                        SegmentOutcome::Exhausted => {
                            return Ok(Validation::Rejected(cursor.exhaustion_reason()))
                        }
                    }
                    seen_sos = true;
                    if !scan_entropy_data(&mut cursor)? {
                        return Ok(Validation::Rejected(cursor.exhaustion_reason()));
                    }
                }
                // Frame headers (SOF): C0–CF except DHT (C4), JPG (C8), DAC (CC).
                0xc0..=0xcf => {
                    if code != 0xc4 && code != 0xc8 && code != 0xcc {
                        seen_sof = true;
                    }
                    if !handle_length_segment(&mut cursor)? {
                        return Ok(Validation::Rejected(segment_reject(&cursor)?));
                    }
                }
                // Any other marker carries a length segment (APPn, DQT, DRI, COM…).
                _ => {
                    if !handle_length_segment(&mut cursor)? {
                        return Ok(Validation::Rejected(segment_reject(&cursor)?));
                    }
                }
            },
        }
    }
}

/// Read the next marker: a `0xFF` (any number of `0xFF` fill bytes) followed by
/// a non-zero, non-`0xFF` code byte.
fn read_marker(cursor: &mut Cursor) -> Result<Marker> {
    let first = match cursor.read_u8()? {
        Some(byte) => byte,
        None => return Ok(Marker::Exhausted),
    };
    if first != 0xff {
        return Ok(Marker::Bad);
    }
    let mut code = match cursor.read_u8()? {
        Some(byte) => byte,
        None => return Ok(Marker::Exhausted),
    };
    while code == 0xff {
        code = match cursor.read_u8()? {
            Some(byte) => byte,
            None => return Ok(Marker::Exhausted),
        };
    }
    if code == 0x00 {
        return Ok(Marker::Bad);
    }
    Ok(Marker::Code(code))
}

enum SegmentOutcome {
    Ok,
    BadLength,
    Exhausted,
}

/// Read a 2-byte big-endian length and skip the segment payload (`length - 2`).
fn read_length_segment(cursor: &mut Cursor) -> Result<SegmentOutcome> {
    let header = match cursor.read_exact_n::<2>()? {
        Some(header) => header,
        None => return Ok(SegmentOutcome::Exhausted),
    };
    let length = u16::from_be_bytes(header) as u64;
    if length < 2 {
        return Ok(SegmentOutcome::BadLength);
    }
    if !cursor.skip(length - 2)? {
        return Ok(SegmentOutcome::Exhausted);
    }
    Ok(SegmentOutcome::Ok)
}

/// Like [`read_length_segment`] but collapses success to `true`; a `false`
/// return means the reason should be taken from [`segment_reject`].
fn handle_length_segment(cursor: &mut Cursor) -> Result<bool> {
    Ok(matches!(read_length_segment(cursor)?, SegmentOutcome::Ok))
}

/// The rejection reason for a failed length segment, re-reading it is avoided by
/// recomputing from the cursor state: exhaustion vs. a bad declared length.
///
/// Called only after [`handle_length_segment`] returned `false`; by then the
/// cursor has advanced to its end on exhaustion, or a bad length was declared.
fn segment_reject(cursor: &Cursor) -> Result<RejectReason> {
    // If bytes remain, the failure was a declared length below 2 (bad
    // structure); otherwise the segment ran past the window.
    if cursor.remaining() > 0 {
        Ok(RejectReason::BadStructure)
    } else {
        Ok(cursor.exhaustion_reason())
    }
}

/// Scan entropy-coded data until the start of the next marker, leaving the
/// cursor positioned at that marker's leading `0xFF`. Handles stuffed `FF 00`
/// bytes, `RSTn` restart markers, and `0xFF` fill bytes. Returns `false` if the
/// window ended with no following marker.
fn scan_entropy_data(cursor: &mut Cursor) -> Result<bool> {
    loop {
        let byte = match cursor.peek_at(0)? {
            Some(byte) => byte,
            None => return Ok(false),
        };
        if byte != 0xff {
            cursor.skip(1)?;
            continue;
        }
        match cursor.peek_at(1)? {
            None => return Ok(false),
            Some(0x00) => {
                cursor.skip(2)?; // Stuffed FF 00: a literal 0xFF in the data.
            }
            Some(0xff) => {
                cursor.skip(1)?; // Fill byte; re-evaluate from the next 0xFF.
            }
            Some(0xd0..=0xd7) => {
                cursor.skip(2)?; // Restart marker inside the scan.
            }
            Some(_) => return Ok(true), // A real marker begins here.
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::test_support::image_source;

    /// A marker segment: `FF code len_hi len_lo payload...` where the 2-byte
    /// length includes itself (so `payload.len() + 2`).
    fn segment(code: u8, payload: &[u8]) -> Vec<u8> {
        let len = (payload.len() + 2) as u16;
        let mut out = vec![0xff, code];
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn valid_jpeg() -> Vec<u8> {
        let mut jpeg = vec![0xff, 0xd8]; // SOI
        jpeg.extend(segment(0xe0, &[b'J', b'F', b'I', b'F', 0])); // APP0
        jpeg.extend(segment(0xdb, &[0x00, 0x01])); // DQT
        jpeg.extend(segment(0xc0, &[0x08, 0x00, 0x01, 0x00, 0x01, 0x01])); // SOF0
        jpeg.extend(segment(0xc4, &[0x00, 0x01])); // DHT
        jpeg.extend(segment(0xda, &[0x01, 0x01, 0x00])); // SOS header
                                                         // Entropy data with a stuffed FF00 and an RST0 restart marker.
        jpeg.extend_from_slice(&[0x12, 0x34, 0xff, 0x00, 0x56, 0xff, 0xd0, 0x78]);
        jpeg.extend_from_slice(&[0xff, 0xd9]); // EOI
        jpeg
    }

    fn validate(bytes: &[u8], max_len: u64) -> Validation {
        let (src, _keep) = image_source(bytes);
        validate_jpeg(&src, 0, max_len).unwrap()
    }

    #[test]
    fn accepts_a_valid_jpeg_and_reports_its_length() {
        let jpeg = valid_jpeg();
        let len = jpeg.len() as u64;
        assert_eq!(validate(&jpeg, 1 << 20), Validation::Valid { length: len });
    }

    #[test]
    fn length_stops_at_eoi_ignoring_trailing_bytes() {
        let jpeg = valid_jpeg();
        let expected = jpeg.len() as u64;
        let mut with_trailer = jpeg;
        with_trailer.extend_from_slice(&[0x00u8; 16]);
        assert_eq!(
            validate(&with_trailer, 1 << 20),
            Validation::Valid { length: expected }
        );
    }

    #[test]
    fn rejects_missing_soi() {
        let mut jpeg = valid_jpeg();
        jpeg[1] = 0xc0; // not D8
        assert_eq!(
            validate(&jpeg, 1 << 20),
            Validation::Rejected(RejectReason::Signature)
        );
    }

    #[test]
    fn rejects_scan_before_frame_header() {
        let mut jpeg = vec![0xff, 0xd8]; // SOI
        jpeg.extend(segment(0xda, &[0x01, 0x01, 0x00])); // SOS with no preceding SOF
        jpeg.extend_from_slice(&[0x12, 0x34, 0xff, 0xd9]);
        assert_eq!(
            validate(&jpeg, 1 << 20),
            Validation::Rejected(RejectReason::MissingRequiredSegment)
        );
    }

    #[test]
    fn rejects_eoi_without_scan() {
        let mut jpeg = vec![0xff, 0xd8]; // SOI
        jpeg.extend(segment(0xc0, &[0x08, 0x00, 0x01, 0x00, 0x01, 0x01])); // SOF0
        jpeg.extend_from_slice(&[0xff, 0xd9]); // EOI with no SOS
        assert_eq!(
            validate(&jpeg, 1 << 20),
            Validation::Rejected(RejectReason::MissingRequiredSegment)
        );
    }

    #[test]
    fn rejects_bad_length_segment() {
        let mut jpeg = vec![0xff, 0xd8];
        jpeg.extend_from_slice(&[0xff, 0xe0, 0x00, 0x01]); // APP0 with length 1 (< 2)
        jpeg.extend_from_slice(&[0xff, 0xd9]);
        assert_eq!(
            validate(&jpeg, 1 << 20),
            Validation::Rejected(RejectReason::BadStructure)
        );
    }

    #[test]
    fn rejects_truncated_before_eoi() {
        let jpeg = valid_jpeg();
        let truncated = &jpeg[..jpeg.len() - 2]; // drop the EOI
        assert_eq!(
            validate(truncated, 1 << 20),
            Validation::Rejected(RejectReason::Truncated)
        );
    }

    #[test]
    fn reports_oversized_when_structure_exceeds_max_len() {
        let jpeg = valid_jpeg();
        assert_eq!(
            validate(&jpeg, 12),
            Validation::Rejected(RejectReason::Oversized)
        );
    }
}
