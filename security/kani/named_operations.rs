#[path = "../../warpgate-named-ops/src/decision.rs"]
mod decision;

use decision::{ArgumentError, Class, Part, assemble, class_permits, match_arguments};

fn any_class() -> Class {
    if kani::any() { Class::Read } else { Class::Change }
}

/// docs/named-operations.md「変更の操作は、名前で許可されたときだけ実行できる。
/// 読み取りの操作は、読み取りが許可されているか、名前で許可されたときに実行できる。」
#[kani::proof]
fn a_change_operation_runs_only_when_granted() {
    let class = any_class();
    let read_allowed: bool = kani::any();
    let granted: bool = kani::any();
    let permits = class_permits(class, read_allowed, granted);

    match class {
        Class::Change => assert_eq!(permits, granted),
        Class::Read => assert_eq!(permits, read_allowed || granted),
    }
    kani::cover!(class == Class::Change && read_allowed && !permits, "reads allowed do not open a change");
    kani::cover!(class == Class::Change && permits, "a granted change runs");
}

/// docs/named-operations.md「宣言した引数はちょうど 1 回ずつ必要です。重複、不足、
/// 宣言していない引数は拒否します。」
#[kani::proof]
#[kani::unwind(6)]
fn arguments_are_matched_exactly_once() {
    // Names are only compared for equality, and seven names (three declared,
    // four given) have at most seven distinct values: names from 0 to 7
    // cover every pattern of equal and unequal names
    let declared_all: [u8; 3] = kani::any();
    let provided_all: [u8; 4] = kani::any();
    kani::assume(declared_all.iter().chain(provided_all.iter()).all(|name| *name < 8));
    let declared_len: usize = kani::any();
    let provided_len: usize = kani::any();
    kani::assume(declared_len <= 3 && provided_len <= 4);
    let declared = &declared_all[..declared_len];
    let provided = &provided_all[..provided_len];
    // The catalog parser refuses repeated parameter names
    for i in 0..declared_len {
        for j in 0..i {
            kani::assume(declared[i] != declared[j]);
        }
    }
    let mut slots_all = [usize::MAX; 3];
    let slots = &mut slots_all[..declared_len];

    match match_arguments(declared, provided, slots) {
        Ok(()) => {
            assert_eq!(provided_len, declared_len);
            for i in 0..declared_len {
                assert!(slots[i] < provided_len);
                assert_eq!(provided[slots[i]], declared[i]);
            }
            for key in provided {
                assert!(declared.contains(key));
            }
        }
        Err(ArgumentError::Unknown(i)) => assert!(i < provided_len && !declared.contains(&provided[i])),
        Err(ArgumentError::Duplicate(i)) => {
            assert!(i < provided_len);
            assert!(provided[..i].contains(&provided[i]));
        }
        Err(ArgumentError::Missing(i)) => assert!(i < declared_len && !provided.contains(&declared[i])),
    }
    kani::cover!(declared_len == 2 && provided_len == 2 && provided[0] == declared[1], "arguments in another order");
    kani::cover!(provided_len == 3 && declared_len == 2, "an extra argument");
}

fn any_part<'a>(literal: &'a [u8], prefix: &'a [u8]) -> Part<'a> {
    match kani::any::<u8>() % 3 {
        0 => Part::Literal(literal),
        1 => Part::Value { prefix, param: 0 },
        // Every index from 2 up is out of range for two values and behaves
        // the same, so 0, 1 and 2 cover all of them
        _ => Part::Value { prefix: &[], param: (kani::any::<u8>() % 3) as usize },
    }
}

/// docs/named-operations.md「値は、カタログで宣言した 1 つの要素の中にだけ入ります。
/// 値に何が含まれていても、プログラムに渡す引数の数は変わりません。」
#[kani::proof]
#[kani::unwind(5)]
fn each_value_stays_inside_its_own_element() {
    let literal: [u8; 2] = kani::any();
    let prefix: [u8; 1] = kani::any();
    let first: [u8; 2] = kani::any();
    let second: [u8; 2] = kani::any();
    let values: [&[u8]; 2] = [&first, &second];
    let parts = [
        any_part(&literal, &prefix),
        any_part(&literal, &prefix),
        any_part(&literal, &prefix),
    ];

    match assemble(&parts, &values) {
        None => assert!(parts.iter().any(|p| matches!(p, Part::Value { param, .. } if *param >= 2))),
        Some(argv) => {
            assert_eq!(argv.len(), parts.len());
            for (element, part) in argv.iter().zip(parts.iter()) {
                match *part {
                    Part::Literal(text) => assert_eq!(&element[..], text),
                    Part::Value { prefix, param } => {
                        let value = values[param];
                        assert_eq!(element.len(), prefix.len() + value.len());
                        assert_eq!(&element[..prefix.len()], prefix);
                        assert_eq!(&element[prefix.len()..], value);
                    }
                }
            }
        }
    }
    kani::cover!(
        parts.iter().all(|p| matches!(p, Part::Value { .. })) && assemble(&parts, &values).is_some(),
        "an argument vector made only of values"
    );
}
