//! Bounded, streaming cursor over a [`Source`] range, shared by the format
//! validators. **Owner: Task 3.**
//!
//! A cursor reads forward within `[start, start + max_len)` (further clamped to
//! the image size). Every read is bounded and arithmetic is checked, so a
//! validator never reads past its candidate window nor allocates in proportion
//! to the candidate length (see `SECURITY.md`, Resource limits).

use crate::error::Result;
use crate::format::RejectReason;
use crate::source::Source;

/// Internal block size for streaming consumption (for example PNG CRCs).
const CONSUME_BUF_LEN: usize = 8 * 1024;

/// A forward-only, bounds-checked cursor over a candidate window.
pub(crate) struct Cursor<'a> {
    source: &'a Source,
    start: u64,
    pos: u64,
    /// `start + max_len` (saturating): the caller's length cap.
    limit_end: u64,
    /// The effective end: `min(limit_end, image_size)`.
    end: u64,
}

impl<'a> Cursor<'a> {
    /// Create a cursor over `[start, start + max_len)`, clamped to the image.
    pub(crate) fn new(source: &'a Source, start: u64, max_len: u64) -> Self {
        let limit_end = start.saturating_add(max_len);
        let end = limit_end.min(source.size());
        Cursor {
            source,
            start,
            pos: start,
            limit_end,
            end,
        }
    }

    /// Bytes still available before the effective end.
    pub(crate) fn remaining(&self) -> u64 {
        self.end.saturating_sub(self.pos)
    }

    /// Bytes consumed since `start` (the candidate length so far).
    pub(crate) fn consumed(&self) -> u64 {
        self.pos - self.start
    }

    /// Why the cursor ran out: [`RejectReason::Oversized`] when the length cap
    /// was the binding limit, otherwise [`RejectReason::Truncated`] because the
    /// image ended first.
    pub(crate) fn exhaustion_reason(&self) -> RejectReason {
        if self.limit_end <= self.source.size() {
            RejectReason::Oversized
        } else {
            RejectReason::Truncated
        }
    }

    /// Read exactly `N` bytes, advancing the cursor. Returns `Ok(None)` if fewer
    /// than `N` bytes remain.
    pub(crate) fn read_exact_n<const N: usize>(&mut self) -> Result<Option<[u8; N]>> {
        if self.remaining() < N as u64 {
            return Ok(None);
        }
        let mut arr = [0u8; N];
        let got = self.source.read_at(self.pos, &mut arr)?;
        if got < N {
            return Ok(None); // Defensive: the source shrank since opening.
        }
        self.pos += N as u64;
        Ok(Some(arr))
    }

    /// Read one byte, advancing the cursor. `Ok(None)` at the end of the window.
    pub(crate) fn read_u8(&mut self) -> Result<Option<u8>> {
        Ok(self.read_exact_n::<1>()?.map(|a| a[0]))
    }

    /// Look at the byte `ahead` positions from the current one without advancing.
    pub(crate) fn peek_at(&self, ahead: u64) -> Result<Option<u8>> {
        let target = match self.pos.checked_add(ahead) {
            Some(target) if target < self.end => target,
            _ => return Ok(None),
        };
        let mut b = [0u8; 1];
        let got = self.source.read_at(target, &mut b)?;
        if got < 1 {
            Ok(None)
        } else {
            Ok(Some(b[0]))
        }
    }

    /// Advance by `n` bytes. Returns `false` (and advances to the end) if fewer
    /// than `n` bytes remain.
    pub(crate) fn skip(&mut self, n: u64) -> Result<bool> {
        if self.remaining() < n {
            self.pos = self.end;
            return Ok(false);
        }
        self.pos += n;
        Ok(true)
    }

    /// Read `n` bytes in bounded blocks, passing each block to `sink`. Returns
    /// `false` if fewer than `n` bytes were available (the partial bytes are
    /// still delivered to `sink`).
    pub(crate) fn consume<F: FnMut(&[u8])>(&mut self, n: u64, mut sink: F) -> Result<bool> {
        let available = self.remaining();
        let target = available.min(n);
        let mut left = target;
        let mut buf = [0u8; CONSUME_BUF_LEN];
        while left > 0 {
            let want = left.min(buf.len() as u64) as usize;
            let got = self.source.read_at(self.pos, &mut buf[..want])?;
            if got == 0 {
                break;
            }
            sink(&buf[..got]);
            self.pos += got as u64;
            left -= got as u64;
        }
        Ok(target == n && left == 0)
    }
}
