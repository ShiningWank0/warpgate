use std::num::NonZeroU16;

use warpgate_common::terminal_input::TerminalInputBounds;
pub use warpgate_common::terminal_input::{MAX_TERMINAL_COLS, MAX_TERMINAL_ROWS};

pub const fn sane_terminal_size(cols: u16, rows: u16) -> (u16, u16) {
    (
        if cols < 2 {
            80
        } else if cols > MAX_TERMINAL_COLS {
            MAX_TERMINAL_COLS
        } else {
            cols
        },
        if rows < 2 {
            24
        } else if rows > MAX_TERMINAL_ROWS {
            MAX_TERMINAL_ROWS
        } else {
            rows
        },
    )
}

/// [`sane_terminal_size`] as the emulator takes it: rows, then columns
pub fn emulator_size(cols: u16, rows: u16) -> (NonZeroU16, NonZeroU16) {
    let (cols, rows) = sane_terminal_size(cols, rows);
    let non_zero = |value| NonZeroU16::new(value).unwrap_or(NonZeroU16::MIN);
    (non_zero(rows), non_zero(cols))
}

/// Headless VT that can make snapshots
pub struct TerminalScreen {
    parser: vt100::Parser,
    bounds: TerminalInputBounds,
    /// Makes the next call panic, standing in for a failure inside the
    /// emulator, so tests can show what the caller does with one.
    #[cfg(test)]
    fail_next: bool,
}

impl Default for TerminalScreen {
    fn default() -> Self {
        Self::new(80, 24)
    }
}

impl TerminalScreen {
    pub fn new(cols: u16, rows: u16) -> Self {
        let (rows, cols) = emulator_size(cols, rows);
        Self {
            parser: vt100::Parser::new(rows, cols, 0),
            bounds: TerminalInputBounds::new(),
            #[cfg(test)]
            fail_next: false,
        }
    }

    #[cfg(test)]
    pub(crate) const fn fail_next_call(&mut self) {
        self.fail_next = true;
    }

    #[cfg(test)]
    #[allow(clippy::panic)]
    fn injected_failure(&self) {
        if self.fail_next {
            panic!("injected terminal screen failure");
        }
    }

    #[cfg(not(test))]
    #[allow(clippy::unused_self)]
    const fn injected_failure(&self) {}

    pub fn feed(&mut self, data: &[u8]) {
        self.injected_failure();
        let parser = &mut self.parser;
        self.bounds.filter(data, |piece| parser.process(piece));
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        self.injected_failure();
        let (rows, cols) = emulator_size(cols, rows);
        self.parser.screen_mut().set_size(rows, cols);
    }

    pub fn snapshot(&self) -> Vec<u8> {
        self.injected_failure();
        let screen = self.parser.screen();
        let mut out = Vec::new();
        if screen.alternate_screen() {
            // state_formatted() output does not include this alt mode switch
            out.extend_from_slice(b"\x1b[?1049h");
        }
        out.extend_from_slice(screen.state_formatted().as_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn restored(snapshot: &[u8], cols: u16, rows: u16) -> TerminalScreen {
        let mut restored = TerminalScreen::new(cols, rows);
        restored.feed(snapshot);
        restored
    }

    fn contents(screen: &TerminalScreen) -> String {
        screen.parser.screen().contents()
    }

    #[test]
    fn snapshot_reproduces_the_screen() {
        let mut screen = TerminalScreen::new(80, 24);
        screen.feed(b"hello\r\n\x1b[31mworld\x1b[0m\r\nthird line");
        let restored = restored(&screen.snapshot(), 80, 24);
        assert_eq!(contents(&restored), contents(&screen));
        assert!(contents(&restored).contains("world"));
    }

    #[test]
    fn snapshot_reproduces_the_screen_after_a_resize() {
        let mut screen = TerminalScreen::new(80, 24);
        screen.feed(b"before resize\r\n");
        screen.resize(100, 40);
        screen.feed(b"after resize");
        let restored = restored(&screen.snapshot(), 100, 40);
        assert_eq!(contents(&restored), contents(&screen));
    }

    #[test]
    fn alternate_screen_snapshot_restores_into_alternate_mode() {
        let mut screen = TerminalScreen::new(80, 24);
        screen.feed(b"shell output\r\n");
        screen.feed(b"\x1b[?1049hfullscreen app");
        let restored = restored(&screen.snapshot(), 80, 24);
        assert!(restored.parser.screen().alternate_screen());
        assert_eq!(contents(&restored), contents(&screen));
        assert!(contents(&restored).contains("fullscreen app"));
    }

    #[test]
    fn degenerate_size_does_not_panic() {
        let mut screen = TerminalScreen::new(0, 0);
        screen.feed(b"still fine");
        screen.resize(0, 0);
        assert!(!screen.snapshot().is_empty());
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

    const FINALS: &[u8] = b"@ABCDEFGHJKLMPSTXdmrtnhlsu";

    /// Terminal output: text, wide characters, controls, and sequences of
    /// every kind with parameters from 0 to 3000 (the cap is 1024).
    fn screen_stream(rng: &mut Rng, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len + 64);
        while out.len() < len {
            match rng.below(10) {
                0..=3 => {
                    // Text without digits, so that parameters come only from
                    // the sequences below.
                    const TEXT: &[u8] = b" abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.,-_/~$#%&*()[]{}<>|=+!?'\"";
                    for _ in 0..=rng.below(40) {
                        out.push(TEXT[rng.below(TEXT.len())]);
                    }
                }
                4 => out.extend_from_slice(
                    ["漢", "é", "字", "\r\n", "\t", "\x08"][rng.below(6)].as_bytes(),
                ),
                5 | 6 => {
                    out.extend_from_slice(b"\x1b[");
                    if rng.below(5) == 0 {
                        out.push(b"?><="[rng.below(4)]);
                    }
                    for i in 0..rng.below(4) {
                        if i > 0 {
                            out.push(if rng.below(6) == 0 { b':' } else { b';' });
                        }
                        let value = match rng.below(3) {
                            0 => rng.below(10),
                            1 => rng.below(100),
                            _ => rng.below(3001),
                        };
                        out.extend_from_slice(value.to_string().as_bytes());
                    }
                    out.push(FINALS[rng.below(FINALS.len())]);
                }
                7 => out.extend_from_slice(
                    [
                        &b"\x1b7"[..],
                        b"\x1b8",
                        b"\x1bM",
                        b"\x1bD",
                        b"\x1bE",
                        b"\x1b(0",
                        b"\x1b]0;title\x07",
                        b"\x1bP1$r0m\x1b\\",
                        b"\x1b[?1049h",
                        b"\x1b[?1049l",
                        b"\x1b[?6h",
                        b"\x1b[?6l",
                    ][rng.below(12)],
                ),
                8 => {
                    // A string longer than the cap, which the screen ignores.
                    out.extend_from_slice(b"\x1b]2;");
                    out.extend(std::iter::repeat_n(b'x', rng.below(3000)));
                    out.push(0x07);
                }
                _ => out.push(loop {
                    let byte = rng.next() as u8;
                    if !byte.is_ascii_digit() {
                        break byte;
                    }
                }),
            }
        }
        out
    }

    #[test]
    fn bounded_input_draws_the_same_screen() {
        let mut rng = Rng(0x51de_c0de_2bad_f00d);
        for case in 0..8 {
            let input = screen_stream(&mut rng, 64 * 1024);
            let mut bounded = TerminalScreen::new(80, 24);
            let (rows, cols) = emulator_size(80, 24);
            let mut plain = vt100::Parser::new(rows, cols, 0);
            let mut rest = &input[..];
            while !rest.is_empty() {
                let cut = (1 + rng.below(2048)).min(rest.len());
                bounded.feed(&rest[..cut]);
                plain.process(&rest[..cut]);
                rest = &rest[cut..];
                let (a, b) = (bounded.parser.screen(), plain.screen());
                assert_eq!(
                    a.contents_formatted(),
                    b.contents_formatted(),
                    "case {case}"
                );
                assert_eq!(a.cursor_position(), b.cursor_position(), "case {case}");
                assert_eq!(
                    a.input_mode_formatted(),
                    b.input_mode_formatted(),
                    "case {case}"
                );
                assert_eq!(a.alternate_screen(), b.alternate_screen(), "case {case}");
            }
        }
    }

    /// Records what the parser hands to an emulator.
    #[derive(Default)]
    struct Dispatched {
        largest_parameter: u16,
        largest_osc: usize,
        dcs_body: usize,
        largest_dcs: usize,
    }

    impl vte::Perform for Dispatched {
        fn csi_dispatch(
            &mut self,
            params: &vte::Params,
            intermediates: &[u8],
            _ignore: bool,
            _action: char,
        ) {
            if intermediates
                .first()
                .is_some_and(|i| (0x3c..=0x3f).contains(i))
            {
                return;
            }
            for value in params.iter().flatten() {
                self.largest_parameter = self.largest_parameter.max(*value);
            }
        }

        fn osc_dispatch(&mut self, params: &[&[u8]], _bell_terminated: bool) {
            let body = params.iter().map(|p| p.len()).sum::<usize>();
            self.largest_osc = self.largest_osc.max(body);
        }

        fn hook(&mut self, _params: &vte::Params, _i: &[u8], _ignore: bool, _action: char) {
            self.dcs_body = 0;
        }

        fn put(&mut self, _byte: u8) {
            self.dcs_body += 1;
            self.largest_dcs = self.largest_dcs.max(self.dcs_body);
        }
    }

    /// Any bytes at all: numbers of any length, strings that never end, and
    /// sequences cut and nested anywhere.
    fn any_stream(rng: &mut Rng, len: usize) -> Vec<u8> {
        const PIECES: &[&[u8]] = &[
            b"\x1b[", b"\x1b[?", b"\x1b[>", b"\x1b]", b"\x1bP", b"\x1b_", b"\x1b^", b"\x1bX",
            b"\x1b", b";", b":", b" ", b"\x07", b"\x1b\\", b"\x9c", b"\x18", b"\x1a", b"\r\n",
            b"\x7f", b"@", b"L", b"T", b"q", b"$", b"?",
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
                    let n = rng.below(4000);
                    out.extend(std::iter::repeat_n(b'a' + rng.below(26) as u8, n));
                }
                _ => out.extend_from_slice(PIECES[rng.below(PIECES.len())]),
            }
        }
        out
    }

    #[test]
    fn bounded_input_keeps_every_sequence_within_the_caps() {
        use warpgate_common::terminal_input::{
            MAX_OUTPUT_PER_BYTE, MAX_PARAMETER, MAX_STRING_BODY,
        };

        const MIN_STREAM_BYTES: usize = 512 * 1024;
        const MAX_STREAM_BYTES: usize = 1024 * 1024;
        let mut rng = Rng(0x0dd5_eed5_1234_9876);
        for case in 0..8 {
            let len = MIN_STREAM_BYTES + rng.below(MAX_STREAM_BYTES - MIN_STREAM_BYTES);
            let input = any_stream(&mut rng, len);
            let mut bounds = TerminalInputBounds::new();
            let mut parser = vte::Parser::new();
            let mut seen = Dispatched::default();
            let mut passed = 0_usize;
            let mut rest = &input[..];
            while !rest.is_empty() {
                let cut = (1 + rng.below(4096)).min(rest.len());
                bounds.filter(&rest[..cut], |piece| {
                    passed += piece.len();
                    parser.advance(&mut seen, piece);
                });
                rest = &rest[cut..];
            }
            assert!(passed <= input.len() * MAX_OUTPUT_PER_BYTE, "case {case}");
            assert!(seen.largest_parameter <= MAX_PARAMETER, "case {case}");
            assert!(
                seen.largest_osc <= usize::from(MAX_STRING_BODY),
                "case {case}"
            );
            assert!(
                seen.largest_dcs <= usize::from(MAX_STRING_BODY),
                "case {case}"
            );
            assert!(
                seen.largest_parameter == MAX_PARAMETER,
                "case {case}: the cap was not reached"
            );
        }
    }
}
