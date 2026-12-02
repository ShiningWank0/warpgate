// Property 3: path matching never matches a path the rule does not cover
// (no prefix or wildcard confusion).
//
// `pattern_matches` and `names_key` are `steps_match` and `names_with` with
// the real single-step function. Here the single-step outcome is an
// arbitrary table, so the proof covers every possible step function: a
// pattern matches only a path of the same length whose every step matches,
// and a key is named only when the pattern is longer than its parent path,
// the prefix matches, and the next step names it. Which step kinds match
// which (literal, `*`, typed key, `[]`) is checked exhaustively by the unit
// tests in warpgate-redact/src/core/path.rs.
#[path = "../../warpgate-redact/src/core/path.rs"]
mod path;
#[path = "../../warpgate-redact/src/core/types.rs"]
mod types;

use path::{names_with, steps_match};

/// Up to four steps per pattern and path, each one of three step kinds.
const N: usize = 4;
const KINDS: usize = 3;

struct Steps {
    kinds: [u8; N],
    len: usize,
}

impl Steps {
    fn any() -> Self {
        let kinds: [u8; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= N);
        for kind in kinds {
            kani::assume((kind as usize) < KINDS);
        }
        Self { kinds, len }
    }

    fn get(&self) -> &[u8] {
        &self.kinds[..self.len]
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn a_pattern_matches_only_paths_of_its_length_whose_every_step_matches() {
    let table: [[bool; KINDS]; KINDS] = kani::any();
    let step = |pat: &u8, seg: &u8| table[*pat as usize][*seg as usize];
    let pattern = Steps::any();
    let path = Steps::any();
    let matched = steps_match(pattern.get(), path.get(), step);

    let mut spec = pattern.len == path.len;
    let mut i = 0;
    while spec && i < pattern.len {
        spec = step(&pattern.kinds[i], &path.kinds[i]);
        i += 1;
    }
    assert_eq!(matched, spec);
    kani::cover!(matched && pattern.len == N, "a full-length match");
    kani::cover!(
        !matched && pattern.len < path.len && steps_match(pattern.get(), &path.get()[..pattern.len], step),
        "a pattern matching only a prefix of the path is refused"
    );
    kani::cover!(
        !matched && pattern.len > path.len && steps_match(&pattern.get()[..path.len], path.get(), step),
        "a path matching only a prefix of the pattern is refused"
    );
}

#[kani::proof]
#[kani::unwind(6)]
fn a_key_is_named_only_after_a_matching_prefix_by_the_next_step() {
    let table: [[bool; KINDS]; KINDS] = kani::any();
    let names: [bool; KINDS] = kani::any();
    let step = |pat: &u8, seg: &u8| table[*pat as usize][*seg as usize];
    let pattern = Steps::any();
    let parent = Steps::any();
    let named = names_with(pattern.get(), parent.get(), step, |next: &u8| names[*next as usize]);

    let spec = pattern.len > parent.len
        && steps_match(&pattern.get()[..parent.len], parent.get(), step)
        && names[pattern.kinds[parent.len] as usize];
    assert_eq!(named, spec);
    kani::cover!(named && parent.len == N - 1, "named at depth three");
    kani::cover!(
        !named && pattern.len == parent.len && steps_match(pattern.get(), parent.get(), step),
        "a pattern that ends at the parent names nothing"
    );
}
