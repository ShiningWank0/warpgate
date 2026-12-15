//! The copy of a request body that an HTTP recording keeps: its first
//! [`MAX_CAPTURED_BODY`] bytes, and the length of the whole body. The body
//! itself is forwarded as it arrives; only the copy is limited.
//!
//! Only `std` is used here, so the Kani harnesses in
//! `security/kani/http_capture.rs` include this file as it is.

/// Most bytes of one request body kept for its recording
pub const MAX_CAPTURED_BODY: usize = 64 * 1024;

/// How many bytes of a chunk of `chunk` bytes are kept when `kept` are kept
/// already, of at most `limit`: all of them while they fit, then only what
/// fills the copy up to `limit`
pub const fn take(kept: usize, chunk: usize, limit: usize) -> usize {
    let room = limit.saturating_sub(kept);
    if chunk < room { chunk } else { room }
}

/// The first bytes of a body, up to its limit, and how long the whole body is
#[derive(Debug, Clone)]
pub struct BodyCapture {
    kept: Vec<u8>,
    total: u64,
    limit: usize,
}

impl Default for BodyCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl BodyCapture {
    /// A copy of at most [`MAX_CAPTURED_BODY`] bytes
    pub const fn new() -> Self {
        Self::with_limit(MAX_CAPTURED_BODY)
    }

    /// A copy of at most `limit` bytes
    pub const fn with_limit(limit: usize) -> Self {
        Self {
            kept: Vec::new(),
            total: 0,
            limit,
        }
    }

    /// The next chunk of the body
    pub fn push(&mut self, chunk: &[u8]) {
        let n = take(self.kept.len(), chunk.len(), self.limit);
        if let Some(part) = chunk.get(..n) {
            self.kept.extend_from_slice(part);
        }
        self.total = self.total.saturating_add(chunk.len() as u64);
    }

    pub const fn limit(&self) -> usize {
        self.limit
    }

    /// The bytes kept: the start of the body
    pub fn kept(&self) -> &[u8] {
        &self.kept
    }

    /// The length of the whole body so far
    pub const fn total(&self) -> u64 {
        self.total
    }

    /// Whether the body is longer than what is kept
    pub const fn truncated(&self) -> bool {
        self.total > self.kept.len() as u64
    }
}

/// `bytes` as text when they are UTF-8. When they are the start of a longer
/// body (`cut`), they may end inside a character: that incomplete end is
/// left out. `None` for anything else that is not UTF-8.
pub fn as_text(bytes: &[u8], cut: bool) -> Option<&str> {
    match std::str::from_utf8(bytes) {
        Ok(text) => Some(text),
        // `error_len` is `None` only for an incomplete character at the end
        Err(error) if cut && error.error_len().is_none() => bytes
            .get(..error.valid_up_to())
            .and_then(|valid| std::str::from_utf8(valid).ok()),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_body_is_kept_whole() {
        let mut capture = BodyCapture::new();
        capture.push(b"hello ");
        capture.push(b"world");
        assert_eq!(capture.kept(), b"hello world");
        assert_eq!(capture.total(), 11);
        assert!(!capture.truncated());
    }

    #[test]
    fn a_long_body_is_cut_at_64_kib_and_counted_whole() {
        assert_eq!(MAX_CAPTURED_BODY, 65536);
        let mut capture = BodyCapture::new();
        let chunk = vec![b'x'; 40 * 1024];
        for _ in 0..3 {
            capture.push(&chunk);
        }
        assert_eq!(capture.kept().len(), MAX_CAPTURED_BODY);
        assert_eq!(capture.total(), 3 * 40 * 1024);
        assert!(capture.truncated());
    }

    #[test]
    fn a_body_of_exactly_the_limit_is_not_cut() {
        let mut capture = BodyCapture::with_limit(4);
        capture.push(b"ab");
        capture.push(b"cd");
        capture.push(b"");
        assert_eq!(capture.kept(), b"abcd");
        assert!(!capture.truncated());
        capture.push(b"e");
        assert_eq!(capture.kept(), b"abcd");
        assert_eq!(capture.total(), 5);
        assert!(capture.truncated());
    }

    #[test]
    fn take_fills_up_to_the_limit() {
        assert_eq!(take(0, 3, 4), 3);
        assert_eq!(take(3, 3, 4), 1);
        assert_eq!(take(4, 3, 4), 0);
        assert_eq!(take(9, 3, 4), 0);
    }

    #[test]
    fn text_or_not() {
        assert_eq!(as_text(b"a=1&b=2", false), Some("a=1&b=2"));
        assert_eq!(as_text("日本".as_bytes(), false), Some("日本"));
        // Cut inside the second character
        let cut = &"日本".as_bytes()[..4];
        assert_eq!(as_text(cut, true), Some("日"));
        assert_eq!(as_text(cut, false), None);
        // Invalid in the middle is binary, cut or not
        assert_eq!(as_text(b"a\xffb", true), None);
        assert_eq!(as_text(b"\x89PNG\r\n\x1a\n", false), None);
    }
}
