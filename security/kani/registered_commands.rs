//! Registered commands: what a user's roles allow on a target, and how
//! Warpgate turns an accepted request into the command line the target's
//! shell runs (docs/registered-commands.md). These harnesses and their
//! mutants run only with KANI_SUITE=commands, in a job of their own.

#[path = "../../warpgate-named-ops/src/decision.rs"]
#[allow(dead_code)]
mod decision;
#[path = "../../warpgate-common/src/role_command_policy.rs"]
#[allow(dead_code)]
mod role_command_policy;

use decision::{ArgumentError, Part, assemble, command_line, is_safe_byte, match_arguments};
use role_command_policy::{
    RoleCommands, admits_request, combine, command_permitted, runs_on_target,
};

/// Bytes that mean something to at least one common shell (sh, bash, zsh,
/// dash, fish, csh), inside single quotes or outside them, and whitespace
/// and control bytes
fn is_shell_special(byte: u8) -> bool {
    byte < 0x21
        || byte >= 0x7f
        || matches!(
            byte,
            b'\'' | b'"' | b'\\' | b'$' | b'`' | b'!' | b'*' | b'?' | b'[' | b']' | b'{' | b'}'
                | b'(' | b')' | b'<' | b'>' | b'|' | b'&' | b';' | b'#' | b'~' | b'^'
        )
}

/// docs/registered-commands.md「プログラム、引数の固定部分、値に使えるのは英数字と
/// `_ . - / : @ % + = ,` だけです。」
#[kani::proof]
fn no_safe_byte_is_special_to_a_shell() {
    let byte: u8 = kani::any();
    if is_safe_byte(byte) {
        assert!(!is_shell_special(byte));
    }
    kani::cover!(is_safe_byte(byte) && byte == b'/', "a path separator is safe");
}

/// docs/registered-commands.md「Warpgate は各要素を単一引用符で囲み、空白 1 つで
/// つないだ 1 行をターゲットに送ります。シェルが読み取る単語は、確かめた引数そのものです。」
///
/// The line is exactly `'e1' 'e2'`, and no element contains a quote, a space
/// or any other byte special to a shell, so a POSIX shell reads the elements
/// back as its words. The shape is fixed (two elements of two arbitrary
/// bytes): symbolic lengths made the solver run past its limit. The tests
/// read lines of other shapes back with `quoted_words`, and the harness
/// below covers empty elements.
#[kani::proof]
#[kani::unwind(10)]
fn the_command_line_reads_back_as_the_argv() {
    let first: [u8; 2] = kani::any();
    let second: [u8; 2] = kani::any();
    let argv: [&[u8]; 2] = [&first, &second];

    let result = command_line(&argv);
    kani::cover!(result.is_some(), "two words");
    kani::cover!(result.is_none() && is_safe_byte(first[0]), "a refused byte");
    match result {
        Some(line) => {
            for byte in first.iter().chain(second.iter()) {
                assert!(is_safe_byte(*byte));
                assert!(!is_shell_special(*byte));
            }
            assert_eq!(line.len(), 9);
            let expected = [
                b'\'', first[0], first[1], b'\'', b' ', b'\'', second[0], second[1], b'\'',
            ];
            for (index, byte) in expected.iter().enumerate() {
                assert_eq!(line[index], *byte);
            }
        }
        None => assert!(first.iter().chain(second.iter()).any(|b| !is_safe_byte(*b))),
    }
}

/// An empty element would vanish from the shell's words or shift the
/// others, so no line is built with one
#[kani::proof]
#[kani::unwind(4)]
fn an_empty_element_is_refused() {
    let byte: u8 = kani::any();
    let one = [byte];
    let empty: &[u8] = &[];
    let argv: [&[u8]; 2] = if kani::any() { [empty, &one] } else { [&one, empty] };
    assert!(command_line(&argv).is_none());
    assert!(command_line(&[empty]).is_none());
    assert!(command_line(&[]).is_none());
    kani::cover!(is_safe_byte(byte), "the other element is fine");
}

/// docs/registered-commands.md「宣言した引数はちょうど 1 回ずつ必要です。重複、不足、
/// 宣言していない引数は拒否します。」
#[kani::proof]
#[kani::unwind(6)]
fn arguments_are_matched_exactly_once() {
    let declared_all: [u8; 3] = kani::any();
    let provided_all: [u8; 4] = kani::any();
    let declared_len: usize = kani::any();
    let provided_len: usize = kani::any();
    kani::assume(declared_len <= 3 && provided_len <= 4);
    let declared = &declared_all[..declared_len];
    let provided = &provided_all[..provided_len];
    // The definition parser refuses repeated parameter names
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

/// docs/registered-commands.md「値は、定義の 1 つの要素の中にだけ入ります。」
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

    let result = assemble(&parts, &values);
    let all_values = parts.iter().all(|p| matches!(p, Part::Value { .. }));
    kani::cover!(all_values && result.is_some(), "an argument vector made only of values");
    match result {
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
}

fn any_role() -> RoleCommands {
    RoleCommands {
        any_command: kani::any(),
        secrets_unmasked: kani::any(),
    }
}

/// docs/registered-commands.md「ターゲットでの権限は、そのターゲットを含む、持っている
/// ロールすべての和です。」 and 「どのロールにもなければ、何もできません。」
#[kani::proof]
#[kani::unwind(4)]
fn access_is_the_union_of_the_roles() {
    let all = [any_role(), any_role(), any_role()];
    let len: usize = kani::any();
    kani::assume(len <= 3);
    let roles = &all[..len];
    match combine(roles) {
        None => assert_eq!(len, 0),
        Some(access) => {
            assert!(len > 0);
            assert_eq!(access.any_command, roles.iter().any(|r| r.any_command));
            assert_eq!(access.secrets_masked, !roles.iter().any(|r| r.secrets_unmasked));
        }
    }
    kani::cover!(
        len == 3 && combine(roles).is_some_and(|a| a.any_command) && !roles[2].any_command,
        "an earlier role gives any command"
    );
}

/// docs/registered-commands.md「「任意のコマンド」がなければ、通るのは登録したコマンドの
/// exec だけです。」
#[kani::proof]
fn without_any_command_only_registered_exec_runs() {
    let any_command: bool = kani::any();
    let is_exec: bool = kani::any();
    let registered: bool = kani::any();
    assert_eq!(admits_request(any_command, is_exec), any_command || is_exec);
    assert_eq!(command_permitted(any_command, registered), any_command || registered);
    if !any_command {
        assert!(!admits_request(any_command, false));
        assert!(!command_permitted(any_command, false));
    }
}

/// docs/registered-commands.md「コマンドのターゲットの制限は、ロールが許したものを狭める
/// だけです。」 and 「「選んだターゲットだけ」で選んだターゲットが 1 つもなければ、
/// どのターゲットでも動きません。」
///
/// A command's target list of up to two targets (ids as bytes) and the
/// target a request is for. `assigned`: a role the user holds for the target
/// assigns the command. With "any command" registered commands are not used,
/// so the limit cannot narrow it.
#[kani::proof]
#[kani::unwind(4)]
fn a_target_limit_only_narrows() {
    let listed_all: [u8; 2] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 2);
    let listed = &listed_all[..len];
    let target: u8 = kani::any();
    let all_targets: bool = kani::any();
    let assigned: bool = kani::any();
    let any_command: bool = kani::any();

    let runs = runs_on_target(all_targets, listed.contains(&target));
    // The command is available only where a role assigns it and it runs
    let available = assigned && runs;
    // "All targets": what the roles allow, unchanged
    if all_targets {
        assert_eq!(available, assigned);
    }
    // "Selected targets only": only the listed ones, none when none is listed
    if !all_targets {
        assert_eq!(runs, listed.contains(&target));
        if len == 0 {
            assert!(!runs);
        }
    }
    // A role with "any command" does not use registered commands
    if any_command {
        assert!(command_permitted(any_command, available));
    }
    kani::cover!(!all_targets && len == 2 && runs, "a listed target");
    kani::cover!(!all_targets && len == 2 && !runs, "a target not listed");
    kani::cover!(all_targets && assigned && available, "all targets");
}
