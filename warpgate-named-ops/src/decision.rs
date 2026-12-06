//! The decisions of the registered-commands check that involve no text
//! parsing: pairing arguments with parameters, assembling the argument
//! vector, and writing it as one command line for the target's shell.
//!
//! The Kani harness in `security/kani/registered_commands.rs` loads this
//! file as is, so it uses no dependencies and stays within Rust 2021 (no let
//! chains). Parsing and type checks of the text live in the other modules
//! and are covered by exhaustive and property tests instead.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgumentError {
    /// The provided argument at this index names no declared parameter
    Unknown(usize),
    /// The provided argument at this index repeats an earlier one
    Duplicate(usize),
    /// The declared parameter at this index is not provided
    Missing(usize),
}

/// Pairs declared parameters with provided arguments by name.
///
/// On success `slots[i]` is the index in `provided` of `declared[i]`: every
/// declared parameter is provided exactly once and nothing undeclared is
/// provided. Declared names are distinct (the definition parser ensures it).
pub fn match_arguments<K: PartialEq>(
    declared: &[K],
    provided: &[K],
    slots: &mut [usize],
) -> Result<(), ArgumentError> {
    for (index, key) in provided.iter().enumerate() {
        if !declared.iter().any(|name| name == key) {
            return Err(ArgumentError::Unknown(index));
        }
        if provided.iter().take(index).any(|earlier| earlier == key) {
            return Err(ArgumentError::Duplicate(index));
        }
    }
    for (index, name) in declared.iter().enumerate() {
        let position = provided.iter().position(|key| key == name);
        match (position, slots.get_mut(index)) {
            (Some(position), Some(slot)) => *slot = position,
            _ => return Err(ArgumentError::Missing(index)),
        }
    }
    Ok(())
}

/// One element of a command's argument list in its definition
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part<'a> {
    Literal(&'a [u8]),
    /// `prefix{param}`: the value of the parameter at index `param`, after
    /// a fixed prefix, in one element
    Value {
        prefix: &'a [u8],
        param: usize,
    },
}

/// The argument vector for the program: one element per part, a value only
/// ever inside the element of its own part. `None` if a part names a
/// parameter that has no value.
pub fn assemble(parts: &[Part<'_>], values: &[&[u8]]) -> Option<Vec<Vec<u8>>> {
    let mut argv = Vec::with_capacity(parts.len());
    for part in parts {
        let element = match *part {
            Part::Literal(text) => text.to_vec(),
            Part::Value { prefix, param } => {
                let value = values.get(param)?;
                let mut element = prefix.to_vec();
                element.extend_from_slice(value);
                element
            }
        };
        argv.push(element);
    }
    Some(argv)
}

/// The only bytes a program, an argument literal or a value may contain:
/// letters, digits and `_ . - / : @ % + = ,`. None of them means anything
/// to `sh`, `bash`, `zsh`, `dash`, `fish` or `csh` inside single quotes, or
/// even outside them: no quote, backslash, `$`, backtick, `!`, glob,
/// redirection, separator, whitespace or control byte
pub const fn is_safe_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'_' | b'.' | b'-' | b'/' | b':' | b'@' | b'%' | b'+' | b'=' | b','
        )
}

/// Every byte of `element` is a safe byte, and it is not empty
pub fn is_safe_element(element: &[u8]) -> bool {
    !element.is_empty() && element.iter().all(|&b| is_safe_byte(b))
}

/// The command line the target's login shell runs: each element in single
/// quotes, separated by one space. `None` if any element is empty or has a
/// byte outside [`is_safe_byte`], so the quoting never has to escape
/// anything and every shell reads the same words back
pub fn command_line(argv: &[&[u8]]) -> Option<Vec<u8>> {
    if argv.is_empty() {
        return None;
    }
    // Sized up front: each element, its two quotes and a separator
    let size = argv.iter().fold(0, |total: usize, element| {
        total.saturating_add(element.len().saturating_add(3))
    });
    let mut line = Vec::with_capacity(size);
    for (index, element) in argv.iter().enumerate() {
        if !is_safe_element(element) {
            return None;
        }
        if index > 0 {
            line.push(b' ');
        }
        line.push(b'\'');
        line.extend_from_slice(element);
        line.push(b'\'');
    }
    Some(line)
}

/// How a POSIX shell splits a line made only of single-quoted words and
/// single spaces: the words without their quotes. `None` for anything else.
/// The tests and the Kani harness use it to check [`command_line`]
pub fn quoted_words(line: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut words = Vec::new();
    let mut rest = line;
    loop {
        let (first, after) = rest.split_first()?;
        if *first != b'\'' {
            return None;
        }
        let close = after.iter().position(|&b| b == b'\'')?;
        let (word, closing) = after.split_at_checked(close)?;
        words.push(word.to_vec());
        rest = closing.get(1..)?;
        match rest.split_first() {
            None => return Some(words),
            Some((b' ', next)) => rest = next,
            Some(_) => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments() {
        let mut slots = [0; 2];
        assert_eq!(
            match_arguments(&["a", "b"], &["b", "a"], &mut slots),
            Ok(())
        );
        assert_eq!(slots, [1, 0]);
        assert_eq!(
            match_arguments(&["a", "b"], &["a"], &mut slots),
            Err(ArgumentError::Missing(1))
        );
        assert_eq!(
            match_arguments(&["a"], &["a", "a"], &mut slots),
            Err(ArgumentError::Duplicate(1))
        );
        assert_eq!(
            match_arguments(&["a"], &["c"], &mut slots),
            Err(ArgumentError::Unknown(0))
        );
    }

    #[test]
    fn assembly_keeps_values_inside_their_element() {
        let parts = [
            Part::Literal(b"--lines"),
            Part::Value {
                prefix: b"--unit=",
                param: 0,
            },
        ];
        assert_eq!(
            assemble(&parts, &[b"a.service"]),
            Some(vec![b"--lines".to_vec(), b"--unit=a.service".to_vec()])
        );
        assert_eq!(assemble(&parts, &[]), None);
    }

    #[test]
    fn every_byte_outside_the_safe_set_is_refused() {
        for byte in 0..=255u8 {
            let line = command_line(&[b"/bin/echo", &[b'a', byte]]);
            assert_eq!(line.is_some(), is_safe_byte(byte), "{byte:#x}");
        }
        for meta in b" \t\n\r'\"\\$`!*?[]{}()<>|&;#~^\0" {
            assert!(!is_safe_byte(*meta), "{}", *meta as char);
        }
        assert_eq!(command_line(&[]), None);
        assert_eq!(command_line(&[b"/bin/echo", b""]), None);
    }

    #[test]
    fn the_line_reads_back_as_the_same_words() {
        let argv: [&[u8]; 4] = [b"/usr/bin/systemctl", b"status", b"--", b"a@b.service"];
        let line = command_line(&argv).unwrap();
        assert_eq!(
            line,
            b"'/usr/bin/systemctl' 'status' '--' 'a@b.service'".to_vec()
        );
        assert_eq!(
            quoted_words(&line).unwrap(),
            argv.iter().map(|w| w.to_vec()).collect::<Vec<_>>()
        );
        assert_eq!(quoted_words(b"'a''b'"), None);
        assert_eq!(quoted_words(b"'a' "), None);
        assert_eq!(quoted_words(b"a"), None);
    }
}
