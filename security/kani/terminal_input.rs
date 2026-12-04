#[path = "../../warpgate-common/src/terminal_input.rs"]
#[allow(dead_code)]
mod terminal_input;

use terminal_input::{MAX_OUTPUT_PER_BYTE, MAX_PARAMETER, MAX_STRING_BODY, Mode, TerminalInputBounds};

// Each harness takes one step from any state the filter can be in (and more:
// every counter value within its cap) on any byte. Nothing loops over input.

fn any_mode() -> Mode {
    let tag: u8 = kani::any();
    let n: u16 = kani::any();
    let digits: bool = kani::any();
    let mode = match tag {
        0 => Mode::Ground,
        1 => Mode::Escape,
        2 => Mode::EscapeIntermediate,
        3 => Mode::CsiEntry,
        4 => Mode::CsiParam { value: n, digits },
        5 => Mode::CsiPrivate,
        6 => Mode::CsiIntermediate,
        7 => Mode::CsiIgnore,
        8 => Mode::DcsEntry,
        9 => Mode::DcsParam,
        10 => Mode::DcsIntermediate,
        11 => Mode::DcsIgnore,
        12 => Mode::DcsBody { len: n },
        13 => Mode::OscBody { len: n },
        _ => Mode::SosPmApcBody { len: n },
    };
    kani::assume(mode.is_valid());
    mode
}

fn body_len(mode: Mode) -> Option<u16> {
    match mode {
        Mode::DcsBody { len } | Mode::OscBody { len } | Mode::SosPmApcBody { len } => Some(len),
        _ => None,
    }
}

#[kani::proof]
fn every_step_keeps_the_counters_capped_and_the_output_bounded() {
    let mode = any_mode();
    let byte: u8 = kani::any();
    let mut bounds = TerminalInputBounds { mode };
    let out = bounds.step(byte);

    assert!(bounds.mode.is_valid());
    assert!(out.len() <= MAX_OUTPUT_PER_BYTE);
    assert_eq!(out.as_slice().len(), out.len());
    kani::cover!(out.len() == MAX_OUTPUT_PER_BYTE, "a capped parameter and its end");
    kani::cover!(out.is_empty(), "a byte held back or dropped");
}

#[kani::proof]
fn bytes_outside_parameters_and_string_bodies_pass_unchanged() {
    let mode = any_mode();
    kani::assume(!matches!(mode, Mode::CsiParam { .. }) && body_len(mode).is_none());
    let byte: u8 = kani::any();
    let mut bounds = TerminalInputBounds { mode };
    let out = bounds.step(byte);

    if mode == Mode::CsiEntry && byte.is_ascii_digit() {
        assert!(out.is_empty());
        assert_eq!(
            bounds.mode,
            Mode::CsiParam { value: u16::from(byte - b'0'), digits: true }
        );
    } else {
        assert_eq!(out.as_slice(), [byte].as_slice());
    }
    kani::cover!(bounds.mode == Mode::CsiPrivate, "a private marker");
    kani::cover!(matches!(bounds.mode, Mode::OscBody { len: 0 }), "an OSC starts");
    kani::cover!(matches!(bounds.mode, Mode::DcsBody { len: 0 }), "a DCS body starts");
}

#[kani::proof]
fn a_parameter_is_passed_on_capped_when_it_ends() {
    let value: u16 = kani::any();
    let digits: bool = kani::any();
    let mode = Mode::CsiParam { value, digits };
    kani::assume(mode.is_valid());
    let byte: u8 = kani::any();
    let mut bounds = TerminalInputBounds { mode };
    let out = bounds.step(byte);
    let out = out.as_slice();

    if byte.is_ascii_digit() {
        // Held back, accumulated and capped.
        assert!(out.is_empty());
        let grown = u32::from(value) * 10 + u32::from(byte - b'0');
        let capped = if grown < u32::from(MAX_PARAMETER) { grown } else { u32::from(MAX_PARAMETER) };
        assert_eq!(bounds.mode, Mode::CsiParam { value: capped as u16, digits: true });
        kani::cover!(grown > u32::from(MAX_PARAMETER), "a parameter over the cap");
    } else if out.len() == 1 {
        // Not the end of the parameter, or one without digits.
        assert_eq!(out, [byte].as_slice());
        assert!(!digits || bounds.mode == mode);
    } else {
        // The held-back parameter, in decimal without leading zeros, then the byte.
        assert!(digits);
        let (number, last) = out.split_at(out.len() - 1);
        assert_eq!(last, [byte].as_slice());
        assert!(number.len() == 1 || number[0] != b'0');
        let mut parsed: u32 = 0;
        for &d in number {
            assert!(d.is_ascii_digit());
            parsed = parsed * 10 + u32::from(d - b'0');
        }
        assert_eq!(parsed, u32::from(value));
        assert!(!matches!(bounds.mode, Mode::CsiParam { digits: true, .. }));
        kani::cover!(number.len() == 4, "the cap passed on");
    }
}

#[kani::proof]
fn a_string_body_passes_up_to_its_cap_and_its_end_always_passes() {
    let mode = any_mode();
    let len = body_len(mode);
    kani::assume(len.is_some());
    let len = len.unwrap_or(0);
    let byte: u8 = kani::any();
    let mut bounds = TerminalInputBounds { mode };
    let out = bounds.step(byte);

    match body_len(bounds.mode) {
        // Still in the body: the byte is passed and counted, or dropped at the cap.
        Some(next) if bounds.mode == mode || next == len + 1 => {
            if len < MAX_STRING_BODY {
                assert_eq!(next, len + 1);
                assert_eq!(out.as_slice(), [byte].as_slice());
            } else {
                assert_eq!(next, len);
                assert!(out.is_empty());
            }
            kani::cover!(len == MAX_STRING_BODY && out.is_empty(), "a byte past the cap");
        }
        // The body ended: the byte that ended it is passed.
        _ => {
            assert_eq!(out.as_slice(), [byte].as_slice());
            kani::cover!(bounds.mode == Mode::Escape, "ESC ends a body");
            kani::cover!(bounds.mode == Mode::Ground, "a body ends");
        }
    }
}
