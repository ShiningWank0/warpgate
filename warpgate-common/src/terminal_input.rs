//! Bounds the session output that Warpgate passes to its terminal emulators
//! (command detection and recording snapshots), in line with treating session
//! content as inert data.
//!
//! [`TerminalInputBounds`] sits between the session stream and an emulator. It
//! follows the escape sequence structure of the stream byte by byte, with
//! fixed-size state, and:
//!
//! - holds each numeric parameter of a control sequence (CSI) without a
//!   private marker back until the parameter ends, and passes it on capped at
//!   [`MAX_PARAMETER`]. Every such parameter is a count, a position or a
//!   selector, and the emulators treat any value from the screen size up
//!   the same way, so the cap changes nothing on the screen. Parameters of
//!   sequences with a private marker (`ESC [ ?`, `>`, `<`, `=`) select modes,
//!   such as 1049 or 2004, and are passed unchanged.
//! - passes at most [`MAX_STRING_BODY`] body bytes of each string sequence
//!   (OSC, DCS, SOS, PM, APC) and drops the rest of the body. The emulators
//!   here do not act on string bodies. The terminator is always passed.
//!
//! Every other byte is passed unchanged and in order, so the emulator sees the
//! same text, controls and sequences. Each input byte yields at most
//! [`MAX_OUTPUT_PER_BYTE`] output bytes, and the result does not depend on how
//! the stream is split into chunks.
//!
//! The recording itself is not filtered: only what the emulators see is.
//!
//! The module has no dependencies outside `core` so that the Kani harness in
//! `security/kani/terminal_input.rs` can load it as-is.

#![deny(
    unsafe_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented
)]

/// Largest terminal width the emulators are created or resized to.
pub const MAX_TERMINAL_COLS: u16 = 1024;
/// Largest terminal height the emulators are created or resized to.
pub const MAX_TERMINAL_ROWS: u16 = 512;

/// Cap on a numeric parameter of a control sequence without a private
/// marker: the larger screen dimension.
pub const MAX_PARAMETER: u16 = if MAX_TERMINAL_COLS > MAX_TERMINAL_ROWS {
    MAX_TERMINAL_COLS
} else {
    MAX_TERMINAL_ROWS
};

/// Body bytes of one string sequence passed to the emulator.
pub const MAX_STRING_BODY: u16 = 1024;

/// Output bytes for one input byte: a held-back parameter (up to the four
/// digits of [`MAX_PARAMETER`]) and the byte that ended it.
pub const MAX_OUTPUT_PER_BYTE: usize = 5;

const ESC: u8 = 0x1b;
const CAN: u8 = 0x18;
const SUB: u8 = 0x1a;
const BEL: u8 = 0x07;
const ST_8BIT: u8 = 0x9c;

/// Where the stream is in the escape sequence structure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Ground,
    Escape,
    EscapeIntermediate,
    /// Right after `ESC [`.
    CsiEntry,
    /// Parameters of a CSI without a private marker. `value` is the current
    /// parameter, already capped and not yet passed on; `digits` tells
    /// whether it has any digit.
    CsiParam {
        value: u16,
        digits: bool,
    },
    /// Parameters of a CSI with a private marker, passed unchanged.
    CsiPrivate,
    CsiIntermediate,
    CsiIgnore,
    DcsEntry,
    DcsParam,
    DcsIntermediate,
    DcsIgnore,
    /// Body of a DCS; `len` body bytes passed so far.
    DcsBody {
        len: u16,
    },
    /// Body of an OSC; `len` body bytes passed so far.
    OscBody {
        len: u16,
    },
    /// Body of an SOS, PM or APC; `len` body bytes passed so far.
    SosPmApcBody {
        len: u16,
    },
}

impl Mode {
    /// The counters are within their caps.
    pub const fn is_valid(self) -> bool {
        match self {
            Self::CsiParam { value, .. } => value <= MAX_PARAMETER,
            Self::DcsBody { len } | Self::OscBody { len } | Self::SosPmApcBody { len } => {
                len <= MAX_STRING_BODY
            }
            _ => true,
        }
    }
}

/// The bytes one input byte produces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Output {
    bytes: [u8; MAX_OUTPUT_PER_BYTE],
    len: u8,
}

impl Output {
    const fn empty() -> Self {
        Self {
            bytes: [0; MAX_OUTPUT_PER_BYTE],
            len: 0,
        }
    }

    fn byte(byte: u8) -> Self {
        let mut out = Self::empty();
        out.push(byte);
        out
    }

    /// Ends the parameter held back in `CsiParam` and appends `byte`.
    fn parameter_then(value: u16, digits: bool, byte: u8) -> Self {
        let mut out = Self::empty();
        if digits {
            out.push_number(value);
        }
        out.push(byte);
        out
    }

    fn push(&mut self, byte: u8) {
        if let Some(slot) = self.bytes.get_mut(usize::from(self.len)) {
            *slot = byte;
            self.len = self.len.saturating_add(1);
        }
    }

    /// Appends `value` in decimal, without leading zeros.
    fn push_number(&mut self, value: u16) {
        let mut started = false;
        for divisor in [1000_u16, 100, 10, 1] {
            let digit = value
                .checked_div(divisor)
                .unwrap_or(0)
                .checked_rem(10)
                .unwrap_or(0);
            if started || digit != 0 || divisor == 1 {
                started = true;
                if let Some(&ascii) = b"0123456789".get(usize::from(digit)) {
                    self.push(ascii);
                }
            }
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }

    pub fn len(self) -> usize {
        usize::from(self.len)
    }

    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
}

/// Streaming filter in front of a terminal emulator. See the module
/// documentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalInputBounds {
    pub mode: Mode,
}

impl Default for TerminalInputBounds {
    fn default() -> Self {
        Self::new()
    }
}

/// Output buffer size of [`TerminalInputBounds::filter`].
const CHUNK: usize = 1024;

impl TerminalInputBounds {
    pub const fn new() -> Self {
        Self { mode: Mode::Ground }
    }

    /// Filters `input` and hands the result to `sink` in one or more pieces.
    pub fn filter(&mut self, input: &[u8], mut sink: impl FnMut(&[u8])) {
        let mut buf = [0_u8; CHUNK];
        let mut used = 0_usize;
        for &byte in input {
            let out = self.step(byte);
            if used.saturating_add(out.len()) > CHUNK {
                sink(buf.get(..used).unwrap_or(&[]));
                used = 0;
            }
            for &b in out.as_slice() {
                if let Some(slot) = buf.get_mut(used) {
                    *slot = b;
                    used = used.saturating_add(1);
                }
            }
        }
        if used > 0 {
            sink(buf.get(..used).unwrap_or(&[]));
        }
    }

    /// Takes one input byte and returns what to pass on for it.
    pub fn step(&mut self, byte: u8) -> Output {
        let (next, out) = transition(self.mode, byte);
        self.mode = next;
        out
    }
}

/// A C0 control that the parser executes or ignores without leaving the
/// current sequence: every C0 except CAN, SUB and ESC.
const fn is_c0_in_sequence(byte: u8) -> bool {
    matches!(byte, 0x00..=0x17 | 0x19 | 0x1c..=0x1f)
}

/// CAN and SUB end any sequence; ESC starts a new one.
const fn anywhere(mode: Mode, byte: u8) -> Mode {
    match byte {
        CAN | SUB => Mode::Ground,
        ESC => Mode::Escape,
        _ => mode,
    }
}

fn passed(mode: Mode, byte: u8) -> (Mode, Output) {
    (mode, Output::byte(byte))
}

/// Next mode of a string body, and whether `byte` is part of the body.
const fn string_body(mode: Mode, byte: u8) -> (Mode, bool) {
    match mode {
        Mode::OscBody { .. } => match byte {
            BEL | CAN | SUB => (Mode::Ground, false),
            ESC => (Mode::Escape, false),
            _ => (mode, true),
        },
        Mode::DcsBody { .. } => match byte {
            CAN | SUB | ST_8BIT => (Mode::Ground, false),
            ESC => (Mode::Escape, false),
            _ => (mode, true),
        },
        _ => match byte {
            CAN | SUB => (Mode::Ground, false),
            ESC => (Mode::Escape, false),
            _ => (mode, true),
        },
    }
}

#[allow(clippy::too_many_lines, clippy::match_same_arms)]
fn transition(mode: Mode, byte: u8) -> (Mode, Output) {
    match mode {
        Mode::Ground => passed(anywhere_from_ground(byte), byte),
        Mode::Escape => passed(
            match byte {
                0x20..=0x2f => Mode::EscapeIntermediate,
                b'P' => Mode::DcsEntry,
                b'[' => Mode::CsiEntry,
                b']' => Mode::OscBody { len: 0 },
                b'X' | b'^' | b'_' => Mode::SosPmApcBody { len: 0 },
                0x30..=0x7e => Mode::Ground,
                CAN | SUB => Mode::Ground,
                _ => Mode::Escape,
            },
            byte,
        ),
        Mode::EscapeIntermediate => passed(
            match byte {
                0x30..=0x7e => Mode::Ground,
                _ if is_c0_in_sequence(byte) => mode,
                0x20..=0x2f | 0x7f => mode,
                _ => anywhere(mode, byte),
            },
            byte,
        ),
        Mode::CsiEntry => match byte {
            b'0'..=b'9' => (
                Mode::CsiParam {
                    value: u16::from(byte.saturating_sub(b'0')),
                    digits: true,
                },
                Output::empty(),
            ),
            _ if is_c0_in_sequence(byte) => passed(mode, byte),
            0x20..=0x2f => passed(Mode::CsiIntermediate, byte),
            b':' | b';' => passed(
                Mode::CsiParam {
                    value: 0,
                    digits: false,
                },
                byte,
            ),
            0x3c..=0x3f => passed(Mode::CsiPrivate, byte),
            0x40..=0x7e => passed(Mode::Ground, byte),
            _ => passed(anywhere(mode, byte), byte),
        },
        Mode::CsiParam { value, digits } => match byte {
            b'0'..=b'9' => {
                let digit = u16::from(byte.saturating_sub(b'0'));
                let value = value.saturating_mul(10).saturating_add(digit);
                (
                    Mode::CsiParam {
                        value: if value < MAX_PARAMETER {
                            value
                        } else {
                            MAX_PARAMETER
                        },
                        digits: true,
                    },
                    Output::empty(),
                )
            }
            // Executed or ignored inside the parameter, which goes on.
            _ if is_c0_in_sequence(byte) => passed(mode, byte),
            0x7f => passed(mode, byte),
            0x80..=0xff => passed(mode, byte),
            b':' | b';' => (
                Mode::CsiParam {
                    value: 0,
                    digits: false,
                },
                Output::parameter_then(value, digits, byte),
            ),
            0x20..=0x2f => (
                Mode::CsiIntermediate,
                Output::parameter_then(value, digits, byte),
            ),
            0x3c..=0x3f => (Mode::CsiIgnore, Output::parameter_then(value, digits, byte)),
            0x40..=0x7e => (Mode::Ground, Output::parameter_then(value, digits, byte)),
            _ => (
                anywhere(mode, byte),
                Output::parameter_then(value, digits, byte),
            ),
        },
        Mode::CsiPrivate => passed(
            match byte {
                _ if is_c0_in_sequence(byte) => mode,
                0x20..=0x2f => Mode::CsiIntermediate,
                0x30..=0x3b | 0x7f => mode,
                0x3c..=0x3f => Mode::CsiIgnore,
                0x40..=0x7e => Mode::Ground,
                _ => anywhere(mode, byte),
            },
            byte,
        ),
        Mode::CsiIntermediate => passed(
            match byte {
                _ if is_c0_in_sequence(byte) => mode,
                0x20..=0x2f => mode,
                0x30..=0x3f => Mode::CsiIgnore,
                0x40..=0x7e => Mode::Ground,
                _ => anywhere(mode, byte),
            },
            byte,
        ),
        Mode::CsiIgnore => passed(
            match byte {
                _ if is_c0_in_sequence(byte) => mode,
                0x20..=0x3f | 0x7f => mode,
                0x40..=0x7e => Mode::Ground,
                _ => anywhere(mode, byte),
            },
            byte,
        ),
        Mode::DcsEntry => passed(
            match byte {
                _ if is_c0_in_sequence(byte) => mode,
                0x20..=0x2f => Mode::DcsIntermediate,
                0x30..=0x3f => Mode::DcsParam,
                0x40..=0x7e => Mode::DcsBody { len: 0 },
                0x7f => mode,
                _ => anywhere(mode, byte),
            },
            byte,
        ),
        Mode::DcsParam => passed(
            match byte {
                _ if is_c0_in_sequence(byte) => mode,
                0x20..=0x2f => Mode::DcsIntermediate,
                0x30..=0x3b | 0x7f => mode,
                0x3c..=0x3f => Mode::DcsIgnore,
                0x40..=0x7e => Mode::DcsBody { len: 0 },
                _ => anywhere(mode, byte),
            },
            byte,
        ),
        Mode::DcsIntermediate => passed(
            match byte {
                _ if is_c0_in_sequence(byte) => mode,
                0x20..=0x2f | 0x7f => mode,
                0x30..=0x3f => Mode::DcsIgnore,
                0x40..=0x7e => Mode::DcsBody { len: 0 },
                _ => anywhere(mode, byte),
            },
            byte,
        ),
        Mode::DcsIgnore => passed(anywhere(mode, byte), byte),
        Mode::DcsBody { len } | Mode::OscBody { len } | Mode::SosPmApcBody { len } => {
            let (next, in_body) = string_body(mode, byte);
            if !in_body {
                passed(next, byte)
            } else if len < MAX_STRING_BODY {
                (with_len(mode, len.saturating_add(1)), Output::byte(byte))
            } else {
                (mode, Output::empty())
            }
        }
    }
}

/// Only ESC leaves the ground state.
const fn anywhere_from_ground(byte: u8) -> Mode {
    if byte == ESC {
        Mode::Escape
    } else {
        Mode::Ground
    }
}

const fn with_len(mode: Mode, len: u16) -> Mode {
    match mode {
        Mode::DcsBody { .. } => Mode::DcsBody { len },
        Mode::OscBody { .. } => Mode::OscBody { len },
        Mode::SosPmApcBody { .. } => Mode::SosPmApcBody { len },
        other => other,
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used
)]
mod tests {
    use super::*;

    fn filtered(input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        TerminalInputBounds::new().filter(input, |piece| out.extend_from_slice(piece));
        out
    }

    #[test]
    fn ordinary_terminal_output_passes_unchanged() {
        let samples: &[&[u8]] = &[
            b"plain text\r\n",
            "日本語のテキスト\r\n".as_bytes(),
            b"\x1b[0m\x1b[1;31mred\x1b[0m \x1b[38;5;208mo\x1b[38;2;10;20;30mrgb\x1b[m",
            b"\x1b[H\x1b[2J\x1b[3J\x1b[24;80H\x1b[K\x1b[1K\x1b[2K",
            b"\x1b[?1049h\x1b[?2004h\x1b[?25l\x1b[?1h\x1b=\x1b[?1049l\x1b[?2004l",
            b"\x1b[999C\x1b[999B\x1b[5A\x1b[10D\x1b[3G\x1b[7d\x1b[2;20r",
            b"\x1b[4@\x1b[3P\x1b[2L\x1b[2M\x1b[3S\x1b[3T\x1b[8X",
            b"\x1b]0;user@host: ~\x07\x1b]2;title\x1b\\\x1b]133;A\x07",
            b"\x1bP1$r0m\x1b\\\x1b_payload\x1b\\\x1b^pm\x1b\\\x1bXsos\x1b\\",
            b"\x1b7\x1b8\x1bM\x1bc\x1b(B\x1b)0\x1b#8\x1b[>c\x1b[=c\x1b[<1u\x1b[ q",
            b"\x1b[1:2:3m\x1b[4:3m\x1b[;H\x1b[;;m",
            b"\x1b[38;2;255;255;255m\x1b[1024@\x1b[512L",
        ];
        for sample in samples {
            assert_eq!(
                filtered(sample),
                *sample,
                "{:?}",
                String::from_utf8_lossy(sample)
            );
        }
    }

    #[test]
    fn parameters_are_capped_at_the_screen_size() {
        assert_eq!(filtered(b"\x1b[65535@"), b"\x1b[1024@");
        assert_eq!(filtered(b"\x1b[1025L"), b"\x1b[1024L");
        assert_eq!(filtered(b"\x1b[99999999999999999999T"), b"\x1b[1024T");
        assert_eq!(filtered(b"\x1b[2;70000;3m"), b"\x1b[2;1024;3m");
        assert_eq!(filtered(b"\x1b[5000:6000m"), b"\x1b[1024:1024m");
        assert_eq!(filtered(b"\x1b[5000 q"), b"\x1b[1024 q");
        // Leading zeros carry no value.
        assert_eq!(filtered(b"\x1b[0007C"), b"\x1b[7C");
        assert_eq!(filtered(b"\x1b[000H"), b"\x1b[0H");
    }

    #[test]
    fn controls_inside_a_parameter_keep_their_place_and_the_cap() {
        // A control inside a parameter is executed without ending it.
        assert_eq!(filtered(b"\x1b[99\r99@"), b"\x1b[\r1024@");
        assert_eq!(filtered(b"\x1b[1\n2C"), b"\x1b[\n12C");
        assert_eq!(filtered(b"\x1b[3\x7f4\xc3\xa9C"), b"\x1b[\x7f\xc3\xa934C");
    }

    #[test]
    fn private_mode_parameters_pass_unchanged() {
        let sample = b"\x1b[?1049;2004;1000006h\x1b[>65535c\x1b[=99999c\x1b[<70000u";
        assert_eq!(filtered(sample), sample);
    }

    #[test]
    fn aborted_and_restarted_sequences_flush_the_parameter() {
        assert_eq!(filtered(b"\x1b[70000\x18x"), b"\x1b[1024\x18x");
        assert_eq!(filtered(b"\x1b[70000\x1b[5@"), b"\x1b[1024\x1b[5@");
        assert_eq!(filtered(b"\x1b[12?3h"), b"\x1b[12?3h");
    }

    #[test]
    fn string_bodies_are_capped_and_always_terminated() {
        let long = [b"0;".as_slice(), &[b'a'; 5000]].concat();
        for (open, body, end) in [
            (&b"\x1b]"[..], &long[..], &b"\x07"[..]),
            (b"\x1b]", &long, b"\x1b\\"),
            (b"\x1bPq", &long[2..], b"\x1b\\"),
            (b"\x1bP1$r", &long[2..], b"\x9c"),
            (b"\x1b_", &long[2..], b"\x1b\\"),
            (b"\x1b^", &long[2..], b"\x18"),
            (b"\x1bX", &long[2..], b"\x1a"),
        ] {
            let input = [open, body, end, b"after"].concat();
            let kept = &body[..usize::from(MAX_STRING_BODY)];
            assert_eq!(filtered(&input), [open, kept, end, b"after"].concat());
            // A body within the cap passes whole.
            let short = [open, &body[..100], end].concat();
            assert_eq!(filtered(&short), short);
        }
    }

    #[test]
    fn a_string_without_terminator_stays_capped() {
        let mut input = b"\x1b]0;".to_vec();
        input.extend(std::iter::repeat_n(b'x', 100_000));
        let out = filtered(&input);
        assert_eq!(out.len(), 2 + usize::from(MAX_STRING_BODY));
    }

    #[test]
    fn output_of_a_byte_is_bounded() {
        let mut bounds = TerminalInputBounds::new();
        for byte in b"\x1b[1024" {
            bounds.step(*byte);
        }
        let out = bounds.step(b'@');
        assert_eq!(out.as_slice(), b"1024@");
        assert_eq!(out.len(), MAX_OUTPUT_PER_BYTE);
    }

    /// SplitMix64, so the cases are the same on every run.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// Terminal-like streams: text, controls and sequences of every kind,
    /// with numbers of any length and bodies of any size, cut anywhere.
    fn random_stream(rng: &mut Rng, len: usize) -> Vec<u8> {
        const PIECES: &[&[u8]] = &[
            b"\x1b[",
            b"\x1b[?",
            b"\x1b[>",
            b"\x1b]",
            b"\x1bP",
            b"\x1b_",
            b"\x1b^",
            b"\x1bX",
            b"\x1b",
            b";",
            b":",
            b"\x07",
            b"\x1b\\",
            b"\x9c",
            b"\x18",
            b"\x1a",
            b"\r\n",
            b" ",
            b"\x7f",
            "é".as_bytes(),
            "漢".as_bytes(),
            b"@",
            b"L",
            b"T",
            b"m",
            b"H",
            b"h",
        ];
        let mut out = Vec::with_capacity(len + 64);
        while out.len() < len {
            match rng.below(4) {
                0 => {
                    for _ in 0..=rng.below(24) {
                        out.push(b'0' + rng.below(10) as u8);
                    }
                }
                1 => out.push(rng.next() as u8),
                2 => {
                    let n = rng.below(3000);
                    out.extend(std::iter::repeat_n(b'a' + rng.below(26) as u8, n));
                }
                _ => out.extend_from_slice(PIECES[rng.below(PIECES.len())]),
            }
        }
        out
    }

    const MIN_STREAM_BYTES: usize = 512 * 1024;
    const MAX_STREAM_BYTES: usize = 1024 * 1024;
    const CASES: usize = 8;

    #[test]
    fn random_streams_stay_within_the_bounds_however_they_are_split() {
        let mut rng = Rng(0x7e2d_1a4b_96c3_05f1);
        for case in 0..CASES {
            let len = MIN_STREAM_BYTES + rng.below(MAX_STREAM_BYTES - MIN_STREAM_BYTES);
            let input = random_stream(&mut rng, len);

            let mut whole = Vec::new();
            let mut bounds = TerminalInputBounds::new();
            for &byte in &input {
                let out = bounds.step(byte);
                assert!(out.len() <= MAX_OUTPUT_PER_BYTE);
                assert!(bounds.mode.is_valid(), "case {case}: {:?}", bounds.mode);
                whole.extend_from_slice(out.as_slice());
            }

            let mut split = Vec::new();
            let mut bounds = TerminalInputBounds::new();
            let mut rest = &input[..];
            while !rest.is_empty() {
                let cut = (1 + rng.below(4096)).min(rest.len());
                bounds.filter(&rest[..cut], |piece| split.extend_from_slice(piece));
                rest = &rest[cut..];
            }
            assert_eq!(split, whole, "case {case}: chunking changed the output");
            assert!(whole.len() <= input.len() * MAX_OUTPUT_PER_BYTE);
        }
    }
}
