#!/usr/bin/env python3
"""Deliberate one-line breaks of the redaction core.

Each entry names the source file, the exact snippet, its replacement and the
Kani harness that must fail once it is applied. CI applies one mutation per
job and runs only that harness; a mutation that still verifies means the
harness is too weak.

    python3 security/kani/redact_mutants.py list
    python3 security/kani/redact_mutants.py apply <id>   # prints "<file> <harness>"
"""
import sys
from pathlib import Path

CORE = "warpgate-redact/src/core/"
MUTANTS = {
    "fold-keeps-underscore": (CORE + "matcher.rs",
        "matches!(byte, b'.' | b'-' | b'_')", "matches!(byte, b'.' | b'-')",
        "redact_matcher", "fold_lowercases_and_drops_separators"),
    "scan-case-sensitive": (CORE + "matcher.rs",
        "if byte.to_ascii_lowercase() != *wanted {", "if *byte != *wanted {",
        "redact_matcher", "a_match_at_a_position_is_a_substring_that_folds_to_the_needle"),
    "scan-skips-first-position": (CORE + "matcher.rs",
        "for start in 0..bytes.len() {", "for start in 1..bytes.len() {",
        "redact_matcher", "the_scan_tries_every_needle_at_every_position"),
    "no-reversed-spelling": (CORE + "matcher.rs",
        "std::iter::once(folded).chain(reversed)", "std::iter::once(folded).chain(reversed.filter(|_| false))",
        "redact_matcher", "needles_are_the_documented_spellings"),
    "gate-ignores-bytes": (CORE + "matcher.rs",
        "if !bytes.iter().all(|byte| is_publishable_byte(*byte)) {", "if false {",
        "redact_matcher", "the_gate_approves_exactly_the_clean_bytes"),
    "name-not-gated": (CORE + "matcher.rs",
        "if gate(matcher, name).is_err() {", "if false {",
        "redact_matcher", "nothing_is_published_unless_the_gate_passed"),
    "prefix-matches": (CORE + "path.rs",
        "pattern.len() == path.len()", "pattern.len() <= path.len()",
        "redact_path", "patterns_match_exactly_the_paths_they_cover"),
    "wildcard-names-key": (CORE + "path.rs",
        "Pat::AnyKey | Pat::AnyIndex => false,", "Pat::AnyKey => true,\n            Pat::AnyIndex => false,",
        "redact_path", "keys_are_named_only_by_a_literal_or_typed_step"),
    "identifier-allows-dot": (CORE + "types.rs",
        ".all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))",
        ".all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))",
        "redact_types", "identifier_alphabet_and_length"),
    "port-allows-zero": (CORE + "types.rs",
        "if (1..=65535).contains(&value) {", "if (0..=65535).contains(&value) {",
        "redact_types", "port_accepts_only_1_to_65535"),
    "int-ignores-max": (CORE + "types.rs",
        "parse_int(text).is_some_and(|value| *min <= value && value <= *max)",
        "parse_int(text).is_some_and(|value| *min <= value)",
        "redact_types", "int_accepts_only_decimal_integers_in_range"),
    "duration-extra-unit": (CORE + "types.rs",
        "[b's' | b'm' | b'h' | b'd', ..] => 1,", "[b's' | b'm' | b'h' | b'd' | b'x', ..] => 1,",
        "redact_types", "duration_alphabet_and_length"),
    "image-any-registry": (CORE + "types.rs",
        "if !registries", "if false && !registries",
        "redact_types", "image_alphabet_length_and_registry"),
    "clear-text-unchecked": (CORE + "tree.rs",
        "kind == ScalarKind::Null || is_clear_text(text)", "true",
        "redact_tree", "decisions_are_default_deny"),
    "keys-named-by-any-rule": (CORE + "tree.rs",
        ".position(|rule| names_key(&rule.pattern, parent, key))", ".position(|rule| !rule.pattern.is_empty())",
        "redact_tree", "decisions_are_default_deny"),
    "secret-classed-as-contains": (CORE + "tree.rs",
        "Hit::Exact(_) => Some(Reason::Secret),", "Hit::Exact(_) => Some(Reason::ContainsSecret),",
        "redact_tree", "decisions_are_default_deny"),
    "walk-loses-key-path": (CORE + "tree.rs",
        "path.push(Seg::Key(key));", "path.push(Seg::Index);",
        "redact_tree", "the_walk_applies_each_decision_at_its_own_path"),
    "walk-rewrites-clear-value": (CORE + "tree.rs",
        "None => OutNode::Clear(*kind, text.clone()),", "None => OutNode::Clear(*kind, b\"a\".to_vec()),",
        "redact_tree", "the_walk_applies_each_decision_at_its_own_path"),
}


def main() -> int:
    if sys.argv[1:] == ["list"]:
        print("\n".join(MUTANTS))
        return 0
    if len(sys.argv) == 3 and sys.argv[1] == "apply":
        path, old, new, harness_file, harness = MUTANTS[sys.argv[2]]
        source = Path(path).read_text()
        if source.count(old) != 1:
            print(f"snippet not found exactly once in {path}", file=sys.stderr)
            return 2
        Path(path).write_text(source.replace(old, new))
        print(harness_file, harness)
        return 0
    print(__doc__, file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main())
