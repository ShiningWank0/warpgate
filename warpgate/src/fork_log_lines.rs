//! Keeps every event of the text log on one line: a line break inside a
//! field or message (a name, or a value a client sent) is written as `\n`
//! or `\r`, so it cannot start what looks like another log line. The JSON
//! log already escapes them.
//!
//! Registered secret values are masked here too (see
//! `warpgate_core::secret_masking`), before line breaks are escaped.

use std::io;

use tracing_subscriber::fmt::MakeWriter;

/// Wraps the writer of a text `fmt` layer.
pub struct OneLine<M>(pub M);

impl<'a, M: MakeWriter<'a>> MakeWriter<'a> for OneLine<M> {
    type Writer = OneLineWriter<M::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        OneLineWriter(self.0.make_writer())
    }
}

/// The `fmt` layer formats a whole event and writes it at once, ending
/// with its own line break, which is kept.
pub struct OneLineWriter<W>(W);

impl<W: io::Write> io::Write for OneLineWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let masked = warpgate_core::secret_masking::mask_bytes(buf);
        self.0.write_all(&one_line(&masked))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn one_line(buf: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    let body = buf.strip_suffix(b"\n").unwrap_or(buf);
    if !body.iter().any(|b| matches!(b, b'\n' | b'\r')) {
        return buf.into();
    }
    let mut out = Vec::with_capacity(buf.len() + 8);
    for &b in body {
        match b {
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            _ => out.push(b),
        }
    }
    if body.len() < buf.len() {
        out.push(b'\n');
    }
    out.into()
}

#[cfg(test)]
mod tests {
    use super::one_line;

    #[test]
    fn line_breaks_inside_an_event_are_escaped() {
        assert_eq!(&*one_line(b"INFO user=alice\n"), b"INFO user=alice\n");
        assert_eq!(
            &*one_line("INFO user=田中\nINFO forged\r\n".as_bytes()),
            "INFO user=田中\\nINFO forged\\r\n".as_bytes()
        );
        assert_eq!(&*one_line(b"no newline"), b"no newline");
    }
}
