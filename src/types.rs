//! Shared value types used across every module: [`Format`], [`Sha256`],
//! [`CandidateId`], and [`Candidate`]. These are fully implemented at scaffold
//! time so dependent tasks build and test against fixed, canonical forms.

use std::fmt;

/// A supported recovery format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// Portable Network Graphics.
    Png,
    /// JPEG (JFIF/Exif) still image.
    Jpeg,
}

impl Format {
    /// Every supported format, in a stable order.
    pub const ALL: [Format; 2] = [Format::Png, Format::Jpeg];

    /// The format token used in manifests and candidate IDs (`png` / `jpeg`).
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Png => "png",
            Format::Jpeg => "jpeg",
        }
    }

    /// The exported file extension, without a leading dot (`png` / `jpg`).
    pub fn extension(self) -> &'static str {
        match self {
            Format::Png => "png",
            Format::Jpeg => "jpg",
        }
    }

    /// The fixed leading signature bytes used to locate a candidate start.
    pub fn signature(self) -> &'static [u8] {
        match self {
            Format::Png => &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a],
            Format::Jpeg => &[0xff, 0xd8, 0xff],
        }
    }

    /// Parse a format token as used in manifests and IDs.
    pub fn parse_str(token: &str) -> Option<Format> {
        match token {
            "png" => Some(Format::Png),
            "jpeg" => Some(Format::Jpeg),
            _ => None,
        }
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A SHA-256 digest. Rendered and parsed as 64 lowercase hex characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sha256([u8; 32]);

impl Sha256 {
    /// Wrap 32 raw digest bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Sha256(bytes)
    }

    /// The raw 32 digest bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Render as 64 lowercase hex characters.
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for &byte in &self.0 {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }

    /// Parse exactly 64 lowercase hex characters. Returns `None` for any other
    /// length, uppercase, or non-hex input (manifest hashes are lowercase hex).
    pub fn parse_hex(text: &str) -> Option<Sha256> {
        if text.len() != 64 {
            return None;
        }
        let bytes = text.as_bytes();
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let hi = hex_value(bytes[2 * i])?;
            let lo = hex_value(bytes[2 * i + 1])?;
            *slot = (hi << 4) | lo;
        }
        Some(Sha256(out))
    }
}

impl fmt::Display for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// A candidate identifier: its format and the decimal byte offset of its start.
///
/// The canonical string form is `"{format}-{offset}"`, for example `png-4096`.
/// Parsing rejects any non-canonical spelling (leading zeros, signs, extra text)
/// so that IDs round-trip exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CandidateId {
    /// The candidate's format.
    pub format: Format,
    /// The byte offset of the candidate's first byte within the source.
    pub offset: u64,
}

impl CandidateId {
    /// Construct an identifier from a format and offset.
    pub fn new(format: Format, offset: u64) -> Self {
        CandidateId { format, offset }
    }

    /// The exported file name: the canonical ID with the format extension, for
    /// example `png-4096.png` or `jpeg-4096.jpg`.
    pub fn export_name(&self) -> String {
        format!("{self}.{}", self.format.extension())
    }

    /// Parse the canonical `"{format}-{offset}"` form. Returns `None` unless the
    /// input is exactly the canonical spelling of some identifier.
    pub fn parse(text: &str) -> Option<CandidateId> {
        let (format_token, offset_token) = text.split_once('-')?;
        let format = Format::parse_str(format_token)?;
        let offset: u64 = offset_token.parse().ok()?;
        let id = CandidateId::new(format, offset);
        // Reject non-canonical spellings (e.g. leading zeros) by round-tripping.
        if id.to_string() == text {
            Some(id)
        } else {
            None
        }
    }
}

impl fmt::Display for CandidateId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.format.as_str(), self.offset)
    }
}

/// A validated candidate file located within the source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The candidate's identity (format and start offset).
    pub id: CandidateId,
    /// The validated length in bytes. Always positive.
    pub length: u64,
    /// The SHA-256 of the exact candidate bytes.
    pub sha256: Sha256,
}

impl Candidate {
    /// Construct a candidate.
    pub fn new(id: CandidateId, length: u64, sha256: Sha256) -> Self {
        Candidate { id, length, sha256 }
    }

    /// The candidate's format.
    pub fn format(&self) -> Format {
        self.id.format
    }

    /// The candidate's start offset within the source.
    pub fn offset(&self) -> u64 {
        self.id.offset
    }

    /// The exported file name for this candidate.
    pub fn export_name(&self) -> String {
        self.id.export_name()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_round_trips() {
        let digest = Sha256::from_bytes([0xabu8; 32]);
        let hex = digest.to_hex();
        assert_eq!(hex.len(), 64);
        assert_eq!(Sha256::parse_hex(&hex), Some(digest));
    }

    #[test]
    fn sha256_rejects_bad_hex() {
        assert_eq!(Sha256::parse_hex("short"), None);
        assert_eq!(Sha256::parse_hex(&"A".repeat(64)), None); // uppercase rejected
        assert_eq!(Sha256::parse_hex(&"z".repeat(64)), None); // non-hex rejected
    }

    #[test]
    fn candidate_id_round_trips_and_names() {
        let id = CandidateId::new(Format::Png, 4096);
        assert_eq!(id.to_string(), "png-4096");
        assert_eq!(id.export_name(), "png-4096.png");
        assert_eq!(CandidateId::parse("png-4096"), Some(id));

        let jpeg = CandidateId::new(Format::Jpeg, 0);
        assert_eq!(jpeg.export_name(), "jpeg-0.jpg");
    }

    #[test]
    fn candidate_id_rejects_non_canonical() {
        assert_eq!(CandidateId::parse("png-04096"), None); // leading zero
        assert_eq!(CandidateId::parse("png-+1"), None); // sign
        assert_eq!(CandidateId::parse("gif-1"), None); // unknown format
        assert_eq!(CandidateId::parse("png-"), None); // missing offset
        assert_eq!(CandidateId::parse("png-1-2"), None); // trailing text
    }

    #[test]
    fn format_metadata_is_consistent() {
        assert_eq!(Format::Png.extension(), "png");
        assert_eq!(Format::Jpeg.extension(), "jpg");
        assert_eq!(Format::parse_str("jpeg"), Some(Format::Jpeg));
        assert_eq!(Format::parse_str("jpg"), None);
        assert_eq!(Format::Png.signature().len(), 8);
    }
}
