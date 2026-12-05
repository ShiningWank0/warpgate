//! The decisions of the named-operations gate that involve no text handling.
//!
//! The Kani harness in `security/kani/named_operations.rs` loads this file as
//! is, so it uses no dependencies and stays within Rust 2021 (no let chains).
//! Parsing and type checks of the text live in the other modules and are
//! covered by exhaustive and property tests instead.

/// Whether an operation only reads or changes the target
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Read,
    Change,
}

/// Whether an operation of `class` may run.
///
/// `read_allowed` lets read operations run without naming them. `granted`
/// says the operation is in the set granted by name: a target's allow-list
/// today, an approved request later. A change operation runs only when it is
/// granted by name.
pub const fn class_permits(class: Class, read_allowed: bool, granted: bool) -> bool {
    match class {
        Class::Read => read_allowed || granted,
        Class::Change => granted,
    }
}

/// Whether the session's own ticket lets this operation run: the ticket
/// carries a grant, has not expired, names the operation, and every value the
/// grant restricts is one of its listed values. Nothing else is consulted, so
/// another ticket's grant never counts.
pub const fn ticket_grants(present: bool, live: bool, named: bool, values_within: bool) -> bool {
    present && live && named && values_within
}

/// Whether an operation of `class` may run: as [`class_permits`], granted by
/// the target's own allowed set (`standing`) or by the session's ticket.
/// Without a ticket grant this is exactly the decision before tickets could
/// grant anything.
pub const fn permits(class: Class, read_allowed: bool, standing: bool, ticket: bool) -> bool {
    class_permits(class, read_allowed, standing || ticket)
}

/// Whether every restricted parameter is provided and each of its provided
/// values is one of the listed ones. Parameters that are not restricted may
/// take any value (their type is checked elsewhere).
pub fn values_within<K: PartialEq, V: PartialEq>(
    restricted: &[(K, &[V])],
    provided: &[(K, V)],
) -> bool {
    for (param, allowed) in restricted {
        let mut seen = false;
        for (key, value) in provided {
            if key == param {
                if !allowed.contains(value) {
                    return false;
                }
                seen = true;
            }
        }
        if !seen {
            return false;
        }
    }
    true
}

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
/// provided. Declared names are distinct (the catalog parser ensures it).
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

/// One element of an operation's argument list in the catalog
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn change_needs_a_grant() {
        assert!(!class_permits(Class::Change, true, false));
        assert!(class_permits(Class::Change, false, true));
        assert!(class_permits(Class::Read, true, false));
        assert!(!class_permits(Class::Read, false, false));
    }

    #[test]
    fn a_ticket_grants_only_with_every_condition() {
        assert!(ticket_grants(true, true, true, true));
        for bits in 0u8..15 {
            let b = |n: u8| bits & (1 << n) != 0;
            assert!(!ticket_grants(b(0), b(1), b(2), b(3)));
        }
        assert!(permits(Class::Change, false, false, true));
        assert!(!permits(Class::Change, true, false, false));
    }

    #[test]
    fn restricted_values() {
        let a: &[u8] = &[1, 2];
        assert!(values_within(&[("p", a)], &[("p", 2), ("q", 9)]));
        assert!(!values_within(&[("p", a)], &[("p", 3)]));
        assert!(!values_within(&[("p", a)], &[("q", 1)]));
        assert!(values_within::<&str, u8>(&[], &[("q", 1)]));
    }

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
        let argv = assemble(&parts, &[b"a b; c"]).unwrap();
        assert_eq!(argv, vec![b"--lines".to_vec(), b"--unit=a b; c".to_vec()]);
        assert_eq!(assemble(&parts, &[]), None);
    }
}
