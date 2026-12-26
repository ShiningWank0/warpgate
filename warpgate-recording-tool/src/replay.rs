//! `replay`: the session's screen, redrawn at the original pace.
//!
//! The recorded output is fed to a terminal emulator held in this process,
//! behind the same input bounds that the gateway puts in front of its own
//! emulators. The reader's terminal is sent only the emulator's text cells,
//! filtered like `text` does, and this tool's own cursor and erase
//! sequences: nothing that the session printed reaches it as a control.
//! Colours and other attributes are not shown.

use std::io::{self, Write};
use std::num::NonZeroU16;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

// The same bounds as the gateway's, from its source
#[allow(dead_code)]
#[path = "../../warpgate-common/src/terminal_input.rs"]
mod terminal_input;

use terminal_input::{MAX_TERMINAL_COLS, MAX_TERMINAL_ROWS, TerminalInputBounds};

use crate::items::Stream;
use crate::sanitize::is_shown;

pub struct Screen {
    parser: vt100::Parser,
    bounds: TerminalInputBounds,
}

#[derive(Debug)]
pub struct EmulatorFailed;

fn clamp(value: u32, max: u16) -> NonZeroU16 {
    let value = u16::try_from(value).unwrap_or(max).min(max);
    NonZeroU16::new(value).unwrap_or(NonZeroU16::MIN)
}

impl Screen {
    pub fn new() -> Self {
        Self {
            parser: vt100::Parser::default(),
            bounds: TerminalInputBounds::new(),
        }
    }

    pub fn resize(&mut self, cols: u32, rows: u32) -> Result<(), EmulatorFailed> {
        let rows = clamp(rows, MAX_TERMINAL_ROWS);
        let cols = clamp(cols, MAX_TERMINAL_COLS);
        let parser = &mut self.parser;
        catch_unwind(AssertUnwindSafe(|| {
            parser.screen_mut().set_size(rows, cols);
        }))
        .map_err(|_| EmulatorFailed)
    }

    pub fn feed(&mut self, stream: Stream, data: &[u8]) -> Result<(), EmulatorFailed> {
        if stream == Stream::Input {
            return Ok(());
        }
        let Self { parser, bounds } = self;
        catch_unwind(AssertUnwindSafe(|| {
            bounds.filter(data, |piece| parser.process(piece));
        }))
        .map_err(|_| EmulatorFailed)
    }

    /// The screen's rows as shown: unshown characters become U+FFFD
    pub fn rows(&self) -> Vec<String> {
        let (_, cols) = self.parser.screen().size();
        self.parser
            .screen()
            .rows(0, cols.get())
            .map(|row| {
                row.chars()
                    .map(|c| if is_shown(c) { c } else { '\u{fffd}' })
                    .collect()
            })
            .collect()
    }

    /// Draws the screen from the top left corner of the reader's terminal
    pub fn draw(&self, out: &mut impl Write) -> io::Result<()> {
        let mut frame = String::from("\x1b[H");
        for (n, row) in self.rows().iter().enumerate() {
            if n > 0 {
                frame.push_str("\r\n");
            }
            frame.push_str(row);
            frame.push_str("\x1b[K");
        }
        frame.push_str("\x1b[J");
        out.write_all(frame.as_bytes())?;
        out.flush()
    }
}

/// How long to wait before an item at `time` after one at `previous`
pub fn delay(previous: f32, time: f32, speed: f64, max_wait: f64) -> Duration {
    let gap = f64::from(time - previous);
    if !gap.is_finite() || gap <= 0.0 || speed.is_nan() || speed <= 0.0 {
        return Duration::ZERO;
    }
    Duration::from_secs_f64((gap / speed).min(max_wait).max(0.0))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn only_text_cells_are_drawn() {
        let mut screen = Screen::new();
        screen
            .feed(
                Stream::Output,
                "\x1b[31mred\x1b[0m\r\n\x1b]0;title\x07x\u{202e}y\x1b[999999999;5Hz".as_bytes(),
            )
            .unwrap();
        screen.feed(Stream::Input, b"typed").unwrap();
        let rows = screen.rows();
        assert_eq!(rows[0], "red");
        assert_eq!(rows[1], "x\u{fffd}y");
        assert_eq!(rows[23], "    z");

        let mut out = Vec::new();
        screen.draw(&mut out).unwrap();
        let drawn = String::from_utf8(out).unwrap();
        let without_own: String = drawn
            .replace("\x1b[H", "")
            .replace("\x1b[K", "")
            .replace("\x1b[J", "")
            .replace("\r\n", "\n");
        assert!(!without_own.chars().any(|c| c.is_control() && c != '\n'));
        assert!(!drawn.contains("title"));
        assert!(!drawn.contains("typed"));
    }

    #[test]
    fn sizes_are_bounded() {
        let mut screen = Screen::new();
        screen.resize(u32::MAX, 0).unwrap();
        let size = |screen: &Screen| {
            let (rows, cols) = screen.parser.screen().size();
            (rows.get(), cols.get())
        };
        assert_eq!(size(&screen), (1, MAX_TERMINAL_COLS));
        screen.resize(132, 50).unwrap();
        assert_eq!(size(&screen), (50, 132));
    }

    #[test]
    fn delays() {
        assert_eq!(delay(1.0, 3.0, 1.0, 10.0), Duration::from_secs(2));
        assert_eq!(delay(1.0, 3.0, 2.0, 10.0), Duration::from_secs(1));
        assert_eq!(delay(1.0, 100.0, 1.0, 2.0), Duration::from_secs(2));
        assert_eq!(delay(3.0, 1.0, 1.0, 2.0), Duration::ZERO);
        assert_eq!(delay(0.0, f32::NAN, 1.0, 2.0), Duration::ZERO);
        assert_eq!(delay(0.0, 1.0, 0.0, 2.0), Duration::ZERO);
    }
}
