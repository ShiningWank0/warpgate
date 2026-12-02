//! The request format: `NAME key=value key=value`.
//!
//! Tokens are separated by exactly one ASCII space. Every other byte must be
//! printable ASCII: no quotes are interpreted, and tabs, newlines, NUL and
//! other control bytes are refused, so nothing in a request can be read the
//! way a shell would read it.

use crate::catalog::{is_operation_name, is_param_name};

/// Longest request accepted
pub const MAX_REQUEST_LEN: usize = 2048;
/// Most `key=value` arguments in a request
pub const MAX_ARGUMENTS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request<'a> {
    pub operation: &'a str,
    pub arguments: Vec<(&'a str, &'a str)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatError {
    Empty,
    TooLong,
    /// A byte that is neither printable ASCII nor a single separating space
    ForbiddenByte,
    /// Leading, trailing or repeated spaces
    Spacing,
    BadOperationName,
    /// A token that is not `key=value` with a valid key and a non-empty value
    BadArgument,
    TooManyArguments,
}

pub fn parse(request: &[u8]) -> Result<Request<'_>, FormatError> {
    if request.is_empty() {
        return Err(FormatError::Empty);
    }
    if request.len() > MAX_REQUEST_LEN {
        return Err(FormatError::TooLong);
    }
    if !request.iter().all(|&b| b == b' ' || b.is_ascii_graphic()) {
        return Err(FormatError::ForbiddenByte);
    }
    // Only ASCII is left, so this cannot fail
    let text = std::str::from_utf8(request).map_err(|_| FormatError::ForbiddenByte)?;
    let mut tokens = text.split(' ');
    if text.split(' ').any(str::is_empty) {
        return Err(FormatError::Spacing);
    }
    let operation = tokens.next().ok_or(FormatError::Empty)?;
    if !is_operation_name(operation) {
        return Err(FormatError::BadOperationName);
    }
    let mut arguments = vec![];
    for token in tokens {
        if arguments.len() >= MAX_ARGUMENTS {
            return Err(FormatError::TooManyArguments);
        }
        let (key, value) = token.split_once('=').ok_or(FormatError::BadArgument)?;
        if !is_param_name(key) || value.is_empty() {
            return Err(FormatError::BadArgument);
        }
        arguments.push((key, value));
    }
    Ok(Request {
        operation,
        arguments,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn well_formed() {
        assert_eq!(
            parse(b"unit-logs unit=nginx.service lines=50"),
            Ok(Request {
                operation: "unit-logs",
                arguments: vec![("unit", "nginx.service"), ("lines", "50")],
            })
        );
        assert_eq!(
            parse(b"uptime"),
            Ok(Request {
                operation: "uptime",
                arguments: vec![],
            })
        );
    }

    #[test]
    fn malformed() {
        for (input, error) in [
            (&b""[..], FormatError::Empty),
            (b" uptime", FormatError::Spacing),
            (b"uptime ", FormatError::Spacing),
            (b"a  b=c", FormatError::Spacing),
            (b"a\tb=c", FormatError::ForbiddenByte),
            (b"a\nb=c", FormatError::ForbiddenByte),
            (b"a b=c\0", FormatError::ForbiddenByte),
            (b"a b=\xc3\xa9", FormatError::ForbiddenByte),
            (b"Uptime", FormatError::BadOperationName),
            (b"up;time", FormatError::BadOperationName),
            (b"a b", FormatError::BadArgument),
            (b"a b=", FormatError::BadArgument),
            (b"a =c", FormatError::BadArgument),
            (b"a B=c", FormatError::BadArgument),
            (b"a --b=c", FormatError::BadArgument),
        ] {
            assert_eq!(parse(input), Err(error), "{input:?}");
        }
        assert_eq!(
            parse(&[b'a'; MAX_REQUEST_LEN + 1]),
            Err(FormatError::TooLong)
        );
        let many = format!("a{}", " k=v".repeat(MAX_ARGUMENTS + 1));
        assert_eq!(parse(many.as_bytes()), Err(FormatError::TooManyArguments));
    }
}
