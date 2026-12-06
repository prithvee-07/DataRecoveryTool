//! Manifest v1 reading and writing. **Owner: Task 4.**
//!
//! The manifest is UTF-8 JSON Lines. The first record is the [`Header`]; each
//! later record is a candidate. Both directions stream one record at a time.
//!
//! Reading treats every record as untrusted (`SECURITY.md`): each line is bound
//! to [`crate::limits::MAX_MANIFEST_LINE_LEN`], integers are nonnegative with no
//! leading zeros, the schema is closed (unknown or duplicate keys are rejected),
//! and candidate records are checked for a canonical ID consistent with their
//! `format`/`offset`, a positive length, and a range within the image. A parser
//! for exactly this flat schema is used instead of a general JSON library to
//! keep the untrusted-input surface small; it accepts the canonical single-line
//! form this module writes (string escapes and nested values are rejected).
//!
//! Cross-record invariants (strictly ascending offsets, duplicate IDs, total
//! candidate count) are the streaming consumer's responsibility; see
//! [`crate::exporter`].

use std::io::{BufRead, Read, Write};

use crate::error::{Error, Limit, Result};
use crate::limits;
use crate::types::{Candidate, CandidateId, Format, Sha256};

/// The manifest header record (`type: "header"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Schema version; always [`crate::limits::MANIFEST_VERSION`] for v1.
    pub version: u32,
    /// Size of the scanned image in bytes.
    pub image_size: u64,
    /// SHA-256 of the scanned image, lowercase hex in the serialized form.
    pub image_sha256: Sha256,
}

impl Header {
    /// Build a v1 header for an image of the given size and digest.
    pub fn new(image_size: u64, image_sha256: Sha256) -> Self {
        Header {
            version: limits::MANIFEST_VERSION,
            image_size,
            image_sha256,
        }
    }
}

/// Write the header record followed by a newline.
pub fn write_header<W: Write>(out: &mut W, header: &Header) -> Result<()> {
    writeln!(
        out,
        "{{\"type\":\"header\",\"version\":{},\"image_size\":{},\"image_sha256\":\"{}\"}}",
        header.version,
        header.image_size,
        header.image_sha256.to_hex()
    )?;
    Ok(())
}

/// Write one candidate record followed by a newline.
pub fn write_candidate<W: Write>(out: &mut W, candidate: &Candidate) -> Result<()> {
    writeln!(
        out,
        "{{\"type\":\"candidate\",\"id\":\"{}\",\"format\":\"{}\",\"offset\":{},\"length\":{},\"sha256\":\"{}\"}}",
        candidate.id,
        candidate.format().as_str(),
        candidate.offset(),
        candidate.length,
        candidate.sha256.to_hex()
    )?;
    Ok(())
}

/// Read and validate the header record from the start of the manifest.
pub fn read_header<R: BufRead>(input: &mut R) -> Result<Header> {
    let line = match read_line_bounded(input)? {
        Some(line) => line,
        None => return Err(malformed("empty manifest: missing header record")),
    };
    build_header(parse_object(&line)?)
}

/// Read and validate the next candidate record, checking it against `header`.
/// Returns `Ok(None)` at end of stream.
pub fn read_candidate<R: BufRead>(input: &mut R, header: &Header) -> Result<Option<Candidate>> {
    let line = match read_line_bounded(input)? {
        Some(line) => line,
        None => return Ok(None),
    };
    Ok(Some(build_candidate(parse_object(&line)?, header)?))
}

fn malformed(message: &str) -> Error {
    Error::InvalidManifest(message.to_string())
}

/// Read one line, bounded to `MAX_MANIFEST_LINE_LEN`. Returns `Ok(None)` at a
/// clean end of stream. The trailing newline (and optional `\r`) is stripped.
fn read_line_bounded<R: BufRead>(input: &mut R) -> Result<Option<Vec<u8>>> {
    let limit = limits::MAX_MANIFEST_LINE_LEN as u64 + 1;
    let mut buf = Vec::new();
    let read = input.by_ref().take(limit).read_until(b'\n', &mut buf)?;
    if read == 0 {
        return Ok(None);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    } else if buf.len() as u64 >= limit {
        return Err(Error::LimitExceeded(Limit::ManifestLine));
    }
    Ok(Some(buf))
}

/// Parsed fields of a flat record object. Values are strings or unsigned ints.
#[derive(Default)]
struct Fields {
    rtype: Option<String>,
    version: Option<u64>,
    image_size: Option<u64>,
    image_sha256: Option<String>,
    id: Option<String>,
    format: Option<String>,
    offset: Option<u64>,
    length: Option<u64>,
    sha256: Option<String>,
}

fn parse_object(line: &[u8]) -> Result<Fields> {
    let mut fields = Fields::default();
    let mut i = 0usize;

    skip_ws(line, &mut i);
    expect(line, &mut i, b'{')?;
    skip_ws(line, &mut i);

    if line.get(i) != Some(&b'}') {
        loop {
            skip_ws(line, &mut i);
            let key = parse_string(line, &mut i)?;
            skip_ws(line, &mut i);
            expect(line, &mut i, b':')?;
            skip_ws(line, &mut i);
            match line.get(i) {
                Some(b'"') => {
                    let value = parse_string(line, &mut i)?;
                    assign_string(&mut fields, &key, value)?;
                }
                Some(c) if c.is_ascii_digit() => {
                    let value = parse_uint(line, &mut i)?;
                    assign_uint(&mut fields, &key, value)?;
                }
                _ => return Err(malformed("unexpected value")),
            }
            skip_ws(line, &mut i);
            match line.get(i) {
                Some(b',') => i += 1,
                Some(b'}') => {
                    i += 1;
                    break;
                }
                _ => return Err(malformed("expected ',' or '}'")),
            }
        }
    } else {
        i += 1;
    }

    skip_ws(line, &mut i);
    if i != line.len() {
        return Err(malformed("trailing data after record"));
    }
    Ok(fields)
}

fn skip_ws(line: &[u8], i: &mut usize) {
    while matches!(line.get(*i), Some(b' ') | Some(b'\t')) {
        *i += 1;
    }
}

fn expect(line: &[u8], i: &mut usize, byte: u8) -> Result<()> {
    if line.get(*i) == Some(&byte) {
        *i += 1;
        Ok(())
    } else {
        Err(malformed("unexpected character"))
    }
}

fn parse_string(line: &[u8], i: &mut usize) -> Result<String> {
    if line.get(*i) != Some(&b'"') {
        return Err(malformed("expected string"));
    }
    *i += 1;
    let start = *i;
    while let Some(&c) = line.get(*i) {
        match c {
            b'"' => {
                let slice = &line[start..*i];
                *i += 1;
                return String::from_utf8(slice.to_vec())
                    .map_err(|_| malformed("invalid utf-8 in string"));
            }
            b'\\' => return Err(malformed("string escapes are not supported")),
            0..=0x1f => return Err(malformed("control character in string")),
            _ => *i += 1,
        }
    }
    Err(malformed("unterminated string"))
}

fn parse_uint(line: &[u8], i: &mut usize) -> Result<u64> {
    let start = *i;
    while matches!(line.get(*i), Some(c) if c.is_ascii_digit()) {
        *i += 1;
    }
    let digits = &line[start..*i];
    if digits.is_empty() {
        return Err(malformed("expected number"));
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return Err(malformed("number has a leading zero"));
    }
    let mut value: u64 = 0;
    for &d in digits {
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(d - b'0')))
            .ok_or_else(|| malformed("number out of range"))?;
    }
    Ok(value)
}

fn assign_string(fields: &mut Fields, key: &str, value: String) -> Result<()> {
    let slot = match key {
        "type" => &mut fields.rtype,
        "image_sha256" => &mut fields.image_sha256,
        "id" => &mut fields.id,
        "format" => &mut fields.format,
        "sha256" => &mut fields.sha256,
        "version" | "image_size" | "offset" | "length" => {
            return Err(malformed("field expects a number"))
        }
        _ => return Err(malformed("unknown field")),
    };
    if slot.is_some() {
        return Err(malformed("duplicate field"));
    }
    *slot = Some(value);
    Ok(())
}

fn assign_uint(fields: &mut Fields, key: &str, value: u64) -> Result<()> {
    let slot = match key {
        "version" => &mut fields.version,
        "image_size" => &mut fields.image_size,
        "offset" => &mut fields.offset,
        "length" => &mut fields.length,
        "type" | "image_sha256" | "id" | "format" | "sha256" => {
            return Err(malformed("field expects a string"))
        }
        _ => return Err(malformed("unknown field")),
    };
    if slot.is_some() {
        return Err(malformed("duplicate field"));
    }
    *slot = Some(value);
    Ok(())
}

fn build_header(fields: Fields) -> Result<Header> {
    let rtype = fields.rtype.ok_or_else(|| malformed("missing type"))?;
    if rtype != "header" {
        return Err(malformed("expected a header record"));
    }
    if fields.id.is_some()
        || fields.format.is_some()
        || fields.offset.is_some()
        || fields.length.is_some()
        || fields.sha256.is_some()
    {
        return Err(malformed("candidate field present in header"));
    }
    let version = fields.version.ok_or_else(|| malformed("missing version"))?;
    if version != u64::from(limits::MANIFEST_VERSION) {
        return Err(malformed("unsupported manifest version"));
    }
    let image_size = fields
        .image_size
        .ok_or_else(|| malformed("missing image_size"))?;
    let hex = fields
        .image_sha256
        .ok_or_else(|| malformed("missing image_sha256"))?;
    let image_sha256 = Sha256::parse_hex(&hex).ok_or_else(|| malformed("invalid image_sha256"))?;
    Ok(Header {
        version: limits::MANIFEST_VERSION,
        image_size,
        image_sha256,
    })
}

fn build_candidate(fields: Fields, header: &Header) -> Result<Candidate> {
    let rtype = fields.rtype.ok_or_else(|| malformed("missing type"))?;
    if rtype != "candidate" {
        return Err(malformed("expected a candidate record"));
    }
    if fields.version.is_some() || fields.image_size.is_some() || fields.image_sha256.is_some() {
        return Err(malformed("header field present in candidate"));
    }
    let id_text = fields.id.ok_or_else(|| malformed("missing id"))?;
    let id = CandidateId::parse(&id_text).ok_or_else(|| malformed("invalid id"))?;
    let format_text = fields.format.ok_or_else(|| malformed("missing format"))?;
    let format = Format::parse_str(&format_text).ok_or_else(|| malformed("invalid format"))?;
    let offset = fields.offset.ok_or_else(|| malformed("missing offset"))?;
    let length = fields.length.ok_or_else(|| malformed("missing length"))?;
    let hex = fields.sha256.ok_or_else(|| malformed("missing sha256"))?;
    let sha256 = Sha256::parse_hex(&hex).ok_or_else(|| malformed("invalid sha256"))?;

    if id.format != format {
        return Err(malformed("id does not match format"));
    }
    if id.offset != offset {
        return Err(malformed("id does not match offset"));
    }
    if length == 0 {
        return Err(malformed("length must be positive"));
    }
    let end = offset
        .checked_add(length)
        .ok_or_else(|| malformed("candidate range overflows"))?;
    if end > header.image_size {
        return Err(malformed("candidate range is outside the image"));
    }
    Ok(Candidate::new(id, length, sha256))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn digest(seed: u8) -> Sha256 {
        Sha256::from_bytes([seed; 32])
    }

    fn sample_header() -> Header {
        Header::new(1_000_000, digest(0xab))
    }

    fn reader(bytes: &[u8]) -> Cursor<Vec<u8>> {
        Cursor::new(bytes.to_vec())
    }

    #[test]
    fn round_trips_header_and_candidates() {
        let header = sample_header();
        let candidates = vec![
            Candidate::new(CandidateId::new(Format::Png, 4096), 128, digest(1)),
            Candidate::new(CandidateId::new(Format::Jpeg, 9000), 4242, digest(2)),
        ];

        let mut buf = Vec::new();
        write_header(&mut buf, &header).unwrap();
        for c in &candidates {
            write_candidate(&mut buf, c).unwrap();
        }

        let mut input = reader(&buf);
        assert_eq!(read_header(&mut input).unwrap(), header);
        let mut read_back = Vec::new();
        while let Some(c) = read_candidate(&mut input, &header).unwrap() {
            read_back.push(c);
        }
        assert_eq!(read_back, candidates);
    }

    #[test]
    fn header_only_manifest_reads_with_no_candidates() {
        let header = sample_header();
        let mut buf = Vec::new();
        write_header(&mut buf, &header).unwrap();
        let mut input = reader(&buf);
        assert_eq!(read_header(&mut input).unwrap(), header);
        assert!(read_candidate(&mut input, &header).unwrap().is_none());
    }

    fn header_line() -> String {
        let mut buf = Vec::new();
        write_header(&mut buf, &sample_header()).unwrap();
        String::from_utf8(buf).unwrap()
    }

    fn expect_candidate_error(record: &str) {
        let manifest = format!("{}{record}\n", header_line());
        let mut input = reader(manifest.as_bytes());
        let header = read_header(&mut input).unwrap();
        assert!(matches!(
            read_candidate(&mut input, &header),
            Err(Error::InvalidManifest(_))
        ));
    }

    #[test]
    fn rejects_unknown_and_duplicate_fields() {
        expect_candidate_error(
            r#"{"type":"candidate","id":"png-1","format":"png","offset":1,"length":2,"sha256":"aa","extra":1}"#,
        );
        expect_candidate_error(
            r#"{"type":"candidate","id":"png-1","id":"png-1","format":"png","offset":1,"length":2,"sha256":"aa"}"#,
        );
    }

    #[test]
    fn rejects_inconsistent_id() {
        let good_sha = digest(5).to_hex();
        expect_candidate_error(&format!(
            r#"{{"type":"candidate","id":"png-1","format":"jpeg","offset":1,"length":2,"sha256":"{good_sha}"}}"#,
        ));
        expect_candidate_error(&format!(
            r#"{{"type":"candidate","id":"png-2","format":"png","offset":1,"length":2,"sha256":"{good_sha}"}}"#,
        ));
    }

    #[test]
    fn rejects_out_of_bounds_range_and_zero_length() {
        let good_sha = digest(6).to_hex();
        // image_size is 1_000_000; this range runs past the end.
        expect_candidate_error(&format!(
            r#"{{"type":"candidate","id":"png-999999","format":"png","offset":999999,"length":100,"sha256":"{good_sha}"}}"#,
        ));
        expect_candidate_error(&format!(
            r#"{{"type":"candidate","id":"png-10","format":"png","offset":10,"length":0,"sha256":"{good_sha}"}}"#,
        ));
    }

    #[test]
    fn rejects_malformed_numbers_strings_and_structure() {
        expect_candidate_error(
            r#"{"type":"candidate","id":"png-1","format":"png","offset":01,"length":2,"sha256":"aa"}"#,
        ); // leading zero
        expect_candidate_error(
            r#"{"type":"candidate","id":"png-1","format":"png","offset":1,"length":2,"sha256":"aa"} trailing"#,
        ); // trailing data
        expect_candidate_error(
            r#"{"type":"candidate","id":"png-1","format":"png","offset":1,"length":2,"sha256":"aa"}"#,
        ); // escape rejected
    }

    #[test]
    fn rejects_bad_header() {
        let mut input = reader(
            br#"{"type":"header","version":2,"image_size":10,"image_sha256":"00"}"#.as_ref(),
        );
        assert!(matches!(
            read_header(&mut input),
            Err(Error::InvalidManifest(_))
        )); // unsupported version
    }

    #[test]
    fn rejects_overlong_line() {
        let big = "x".repeat(limits::MAX_MANIFEST_LINE_LEN + 10);
        let mut input = reader(big.as_bytes());
        assert!(matches!(
            read_header(&mut input),
            Err(Error::LimitExceeded(Limit::ManifestLine))
        ));
    }
}
