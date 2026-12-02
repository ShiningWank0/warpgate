#!/usr/bin/env python3
"""Deliberate one-line breaks of the redaction core.

Each entry names the source file, the exact snippet, its replacement and the
check that must fail once it is applied: a Kani harness, or a crate test for
the parts covered by exhaustive or randomised tests instead of proofs. CI
applies one mutation per job and runs only that check; a mutation that still
passes means the check is too weak.

    python3 security/kani/redact_mutants.py list
    python3 security/kani/redact_mutants.py apply <id>   # prints "kani <file> <harness>" or "test <name>"
"""
import sys
from pathlib import Path

CORE = "warpgate-redact/src/core/"
# id: (file, snippet, replacement, checker, target)
#   checker "kani": target is "<harness file> <harness>"
#   checker "test": target is a test name filter for `cargo test -p warpgate-redact --lib`
MUTANTS = {
    # Property 1 (exhaustive and unit tests)
    "fold-keeps-underscore": (CORE + "matcher.rs",
        "matches!(byte, b'.' | b'-' | b'_')", "matches!(byte, b'.' | b'-')",
        "test", "scan_lookup_and_gate_match_the_specification"),
    "scan-case-sensitive": (CORE + "matcher.rs",
        "if byte.to_ascii_lowercase() != *wanted {", "if *byte != *wanted {",
        "test", "scan_lookup_and_gate_match_the_specification"),
    "scan-skips-first-position": (CORE + "matcher.rs",
        "for start in 0..bytes.len() {", "for start in 1..bytes.len() {",
        "test", "scan_lookup_and_gate_match_the_specification"),
    "no-reversed-spelling": (CORE + "matcher.rs",
        "std::iter::once(folded).chain(reversed)", "std::iter::once(folded).chain(reversed.filter(|_| false))",
        "test", "scan_lookup_and_gate_match_the_specification"),
    "gate-ignores-bytes": (CORE + "matcher.rs",
        "if !bytes.iter().all(|byte| is_publishable_byte(*byte)) {", "if false {",
        "test", "the_gate_refuses_unprintable_bytes"),
    "name-not-gated": (CORE + "matcher.rs",
        "if gate(matcher, name).is_err() {", "if false {",
        "test", "publication_requires_every_check"),
    # Property 2
    "text-fitness-ignored": (CORE + "tree.rs",
        "if check.accepts && text_ok {", "if check.accepts {",
        "kani", "redact_tree a_scalar_is_shown_only_when_clean_fit_and_allowed"),
    "path-match-ignored": (CORE + "tree.rs",
        "if !(check.path_matches && check.typed) {", "if !check.typed {",
        "kani", "redact_tree a_scalar_is_shown_only_when_clean_fit_and_allowed"),
    "secret-classed-as-contains": (CORE + "tree.rs",
        "Hit::Exact(_) => return Reason::Secret,\n        Hit::Contains => return Reason::ContainsSecret,\n        Hit::None => {}\n    }\n    let mut first_match",
        "Hit::Exact(_) => return Reason::ContainsSecret,\n        Hit::Contains => return Reason::ContainsSecret,\n        Hit::None => {}\n    }\n    let mut first_match",
        "kani", "redact_tree a_scalar_is_shown_only_when_clean_fit_and_allowed"),
    "key-fitness-ignored": (CORE + "tree.rs",
        "    if !text_ok {\n        return Reason::NoRule;\n    }", "",
        "kani", "redact_tree a_key_is_shown_only_when_clean_fit_and_named"),
    "walk-loses-key-path": (CORE + "tree.rs",
        "path.push(Seg::Key(key));", "path.push(Seg::Index);",
        "test", "the_walk_applies_each_decision_at_its_own_path"),
    "walk-rewrites-clear-value": (CORE + "tree.rs",
        "None => OutNode::Clear(*kind, text.clone()),", "None => OutNode::Clear(*kind, b\"a\".to_vec()),",
        "test", "the_walk_applies_each_decision_at_its_own_path"),
    # Property 3
    "prefix-matches": (CORE + "path.rs",
        "pattern.len() == path.len()", "pattern.len() <= path.len()",
        "kani", "redact_path a_pattern_matches_only_paths_of_its_length_whose_every_step_matches"),
    "names-without-prefix": (CORE + "path.rs",
        "steps_match(prefix, parent, step) && names(next)", "names(next)",
        "kani", "redact_path a_key_is_named_only_after_a_matching_prefix_by_the_next_step"),
    "wildcard-names-key": (CORE + "path.rs",
        "Pat::AnyKey | Pat::AnyIndex => false,", "Pat::AnyKey => true,\n        Pat::AnyIndex => false,",
        "test", "keys_are_named_only_literally_or_by_type"),
    "index-matches-key": (CORE + "path.rs",
        "| (Pat::AnyIndex, Seg::Key(_)) => false,", "=> false,\n        (Pat::AnyIndex, Seg::Key(_)) => true,",
        "test", "single_steps"),
    # Property 4
    "identifier-allows-dot": (CORE + "types.rs",
        ".all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))",
        ".all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))",
        "kani", "redact_types identifier_alphabet_and_length"),
    "port-allows-zero": (CORE + "types.rs",
        "if (1..=65535).contains(&value) {", "if (0..=65535).contains(&value) {",
        "kani", "redact_types port_accepts_only_1_to_65535"),
    "int-ignores-max": (CORE + "types.rs",
        "parse_int(text).is_some_and(|value| *min <= value && value <= *max)",
        "parse_int(text).is_some_and(|value| *min <= value)",
        "kani", "redact_types int_accepts_only_decimal_integers_in_range"),
    "duration-extra-unit": (CORE + "types.rs",
        "[b's' | b'm' | b'h' | b'd', ..] => 1,", "[b's' | b'm' | b'h' | b'd' | b'x', ..] => 1,",
        "kani", "redact_types duration_alphabet_and_length"),
    "port-mapping-host-address": (CORE + "types.rs",
        "    if parts.next().is_some() {\n        return false;\n    }\n", "",
        "test", "port_mappings_stay_in_alphabet_and_length"),
    "image-any-registry": (CORE + "types.rs",
        "if !registries", "if false && !registries",
        "test", "image_references_stay_in_alphabet_length_and_registry"),
}


def main() -> int:
    if sys.argv[1:] == ["list"]:
        print("\n".join(MUTANTS))
        return 0
    if len(sys.argv) == 3 and sys.argv[1] == "apply":
        path, old, new, checker, target = MUTANTS[sys.argv[2]]
        source = Path(path).read_text()
        if source.count(old) != 1:
            print(f"snippet not found exactly once in {path}", file=sys.stderr)
            return 2
        Path(path).write_text(source.replace(old, new))
        print(checker, target)
        return 0
    print(__doc__, file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main())
