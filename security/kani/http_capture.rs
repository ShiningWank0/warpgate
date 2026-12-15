#[path = "../../warpgate-common/src/http_capture.rs"]
#[allow(dead_code)]
mod http_capture;

use http_capture::{BodyCapture, MAX_CAPTURED_BODY, take};

// What is proved: the copy of a request body that an HTTP recording keeps
// (`take` and `BodyCapture::push` in `http_capture.rs`, as they are). Never
// more than its limit is kept; what is kept is exactly the start of the body,
// in order, as long as the limit allows; the length counts the whole body;
// and the copy is marked cut exactly when the body is longer than the limit.
//
// Bounds: `take` for every count of bytes kept, chunk length and limit (any
// `usize`). The copy for every limit up to four bytes, and every body of up
// to three chunks of up to three bytes each, any byte values. The limit in
// use (64 KiB) is the same code with a larger number; the Rust tests check
// it, and that `BodyCapture::new` uses it.
//
// Not proved here: whether the kept bytes are shown as text (`as_text`), and
// the proxy around it, which the Rust tests check.

const MOST_CHUNKS: usize = 3;
const CHUNK: usize = 3;
const MOST_LIMIT: usize = 4;

/// For any count kept up to the limit and any chunk: no more than the
/// chunk, never past the limit, and the whole chunk whenever it fits.
#[kani::proof]
fn take_never_passes_the_limit() {
    let kept: usize = kani::any();
    let chunk: usize = kani::any();
    let limit: usize = kani::any();
    kani::assume(kept <= limit);

    let n = take(kept, chunk, limit);

    assert!(n <= chunk);
    assert!(kept + n <= limit);
    if chunk <= limit - kept {
        assert!(n == chunk);
    } else {
        assert!(kept + n == limit);
    }
    kani::cover!(n == chunk && n > 0, "the whole chunk fits");
    kani::cover!(n < chunk && n > 0, "the chunk is cut");
    kani::cover!(n == 0 && chunk > 0, "the copy is full");
}

/// A body pushed in chunks: the copy is the body's start, up to the limit,
/// the length is the whole body's, and the copy is marked cut exactly when
/// the body is longer than the limit.
#[kani::proof]
#[kani::unwind(14)]
fn the_copy_is_the_start_of_the_body() {
    let limit: usize = kani::any();
    kani::assume(limit <= MOST_LIMIT);
    let count: usize = kani::any();
    kani::assume(count <= MOST_CHUNKS);
    let lengths: [usize; MOST_CHUNKS] = kani::any();
    let bytes: [[u8; CHUNK]; MOST_CHUNKS] = kani::any();

    let mut capture = BodyCapture::with_limit(limit);
    // The whole body, as a reference: at most nine bytes
    let mut body = [0u8; MOST_CHUNKS * CHUNK];
    let mut total = 0;
    for i in 0..MOST_CHUNKS {
        if i < count {
            kani::assume(lengths[i] <= CHUNK);
            let chunk = &bytes[i][..lengths[i]];
            capture.push(chunk);
            body[total..total + chunk.len()].copy_from_slice(chunk);
            total += chunk.len();
        }
    }

    let kept = capture.kept();
    assert!(kept.len() <= limit);
    assert!(kept.len() == if total < limit { total } else { limit });
    assert!(kept == &body[..kept.len()]);
    assert!(capture.total() == total as u64);
    assert!(capture.truncated() == (total > limit));

    kani::cover!(count == MOST_CHUNKS && !capture.truncated() && total > 0, "several chunks, whole");
    kani::cover!(capture.truncated() && kept.len() == limit && limit > 0, "cut at the limit");
    kani::cover!(total == limit && limit > 0, "exactly the limit, not cut");
}

/// The copy in use is limited to 64 KiB.
#[kani::proof]
fn the_copy_in_use_is_64_kib() {
    assert!(BodyCapture::new().limit() == MAX_CAPTURED_BODY);
    assert!(MAX_CAPTURED_BODY == 64 * 1024);
}
