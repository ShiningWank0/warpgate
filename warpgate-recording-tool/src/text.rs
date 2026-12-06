//! `text`: the session's output as plain text.
//!
//! Escape sequences are parsed and dropped. A carriage return that is not
//! followed by a line feed starts a new line, so text that a program drew
//! over is kept. Every other control character and every invisible
//! formatting character is written as a visible `\u{..}` mark (see
//! [`crate::sanitize`]). Nothing the session printed reaches the reader's
//! terminal as a control.

use std::io::{self, Write};

use vte::{Parser, Perform};

use crate::items::Stream;
use crate::sanitize::{is_shown, mark};

struct Plain<'a> {
    out: &'a mut String,
    /// A carriage return waiting for what follows it
    pending_cr: bool,
}

impl Plain<'_> {
    fn settle_cr(&mut self) {
        if self.pending_cr {
            self.pending_cr = false;
            self.out.push('\n');
        }
    }
}

impl Perform for Plain<'_> {
    fn print(&mut self, c: char) {
        self.settle_cr();
        if is_shown(c) {
            self.out.push(c);
        } else {
            self.out.push_str(&mark(c));
        }
    }

    fn execute(&mut self, byte: u8) {
        match byte {
            b'\n' => {
                self.pending_cr = false;
                self.out.push('\n');
            }
            b'\r' => {
                self.settle_cr();
                self.pending_cr = true;
            }
            b'\t' => {
                self.settle_cr();
                self.out.push('\t');
            }
            other => {
                self.settle_cr();
                self.out.push_str(&mark(char::from(other)));
            }
        }
    }
}

/// Turns the recorded streams into text. Output and error share one
/// terminal, so they share one parser; typed input, when asked for, is shown
/// on lines of its own marked `[input]`.
pub struct TextWriter {
    output: Parser,
    input: Parser,
    pending_cr: bool,
    /// Whether the text written so far ends a line
    line_start: bool,
    include_input: bool,
}

impl TextWriter {
    pub fn new(include_input: bool) -> Self {
        Self {
            output: Parser::new(),
            input: Parser::new(),
            pending_cr: false,
            line_start: true,
            include_input,
        }
    }

    pub fn push(&mut self, stream: Stream, data: &[u8], out: &mut impl Write) -> io::Result<()> {
        let mut text = String::new();
        match stream {
            Stream::Output | Stream::Error => {
                let mut plain = Plain {
                    out: &mut text,
                    pending_cr: self.pending_cr,
                };
                self.output.advance(&mut plain, data);
                self.pending_cr = plain.pending_cr;
            }
            Stream::Input if self.include_input => {
                let mut typed = String::new();
                let mut plain = Plain {
                    out: &mut typed,
                    pending_cr: false,
                };
                self.input.advance(&mut plain, data);
                if !self.line_start {
                    text.push('\n');
                }
                for line in typed.trim_end_matches('\n').split('\n') {
                    text.push_str("[input] ");
                    text.push_str(line);
                    text.push('\n');
                }
            }
            Stream::Input => {}
        }
        if let Some(last) = text.chars().last() {
            self.line_start = last == '\n';
        }
        out.write_all(text.as_bytes())
    }

    pub fn finish(&mut self, out: &mut impl Write) -> io::Result<()> {
        if self.pending_cr {
            self.pending_cr = false;
            out.write_all(b"\n")?;
        }
        out.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(chunks: &[(Stream, &[u8])], include_input: bool) -> String {
        let mut writer = TextWriter::new(include_input);
        let mut out = Vec::new();
        for (stream, data) in chunks {
            writer.push(*stream, data, &mut out).unwrap();
        }
        writer.finish(&mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn sequences_are_dropped_and_controls_marked() {
        let got = text(
            &[(
                Stream::Output,
                b"\x1b[31mred\x1b[0m \x1b]0;title\x07ok\x07\x08 \x1bP1$r\x1b\\end\r\n",
            )],
            false,
        );
        assert_eq!(got, "red ok\\u{7}\\u{8} end\n");
    }

    #[test]
    fn a_sequence_split_between_chunks_is_still_dropped() {
        let got = text(
            &[
                (Stream::Output, b"a\x1b[3"),
                (Stream::Error, b"1mb\r"),
                (Stream::Output, b"\nc"),
            ],
            false,
        );
        assert_eq!(got, "ab\nc");
    }

    #[test]
    fn invisible_characters_are_marked() {
        let got = text(
            &[(Stream::Output, "x\u{202e}y\u{200b}z\u{9b}2J".as_bytes())],
            false,
        );
        assert_eq!(got, "x\\u{202e}y\\u{200b}z\\u{9b}2J");
    }

    #[test]
    fn a_bare_carriage_return_starts_a_line() {
        let got = text(&[(Stream::Output, b"10%\r50%\r100%\r\ndone\r")], false);
        assert_eq!(got, "10%\n50%\n100%\ndone\n");
    }

    #[test]
    fn input_is_shown_only_when_asked() {
        let chunks: &[(Stream, &[u8])] = &[
            (Stream::Output, b"$ "),
            (Stream::Input, b"ls\x1b[A\r"),
            (Stream::Output, b"ls\r\n"),
        ];
        assert_eq!(text(chunks, false), "$ ls\n");
        assert_eq!(text(chunks, true), "$ \n[input] ls\nls\n");
    }
}
