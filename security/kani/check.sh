#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)-$(uname -m)" != "Linux-x86_64" ]]; then
    printf '%s\n' 'The pinned Kani bundle requires Linux x86-64.' >&2
    exit 1
fi

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
work_dir=$(mktemp -d)
trap 'rm -rf -- "$work_dir"' EXIT
version=kani-0.68.0
archive="$work_dir/kani.tar.gz"
checksum=32e2b484d73ede0bbf64a2cf0879c4259422497d8aec4ee67d448de9ae7843d3

curl --fail --silent --show-error --location --retry 3 --proto '=https' --proto-redir '=https' \
    "https://github.com/model-checking/kani/releases/download/$version/$version-x86_64-unknown-linux-gnu.tar.gz" \
    --output "$archive"
printf '%s  %s\n' "$checksum" "$archive" | sha256sum --check
tar --extract --gzip --file "$archive" --directory "$work_dir"

bundle="$work_dir/$version"
toolchain=$(cat "$bundle/rust-toolchain-version")
rustup toolchain install "$toolchain" --profile minimal
sysroot=$(rustup run "$toolchain" rustc --print sysroot)
export PATH="$bundle/bin:$PATH"
export LD_LIBRARY_PATH="$sysroot/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

harnesses=(ticket_redemption ssh_session_deadline ssh_channel_policy ticket_requests named_operations)
sources=(
    warpgate-common/src/ticket_policy.rs
    warpgate-common/src/ssh_channel_policy.rs
    warpgate-common/src/ticket_request_policy.rs
    warpgate-protocol-ssh/src/server/session_deadline.rs
    warpgate-named-ops/src/decision.rs
)

# The standalone driver can leave build files next to its input on failure.
mkdir "$work_dir/src"
(
    cd "$repo_dir"
    for harness in "${harnesses[@]}"; do
        cp --parents -- "security/kani/$harness.rs" "$work_dir/src"
    done
    cp --parents -- "${sources[@]}" security/kani/mutations.tsv "$work_dir/src"
)

# Every harness is small: loops run at most a handful of times and the
# solver finishes in seconds. The limits make a blow-up fail fast instead of
# exhausting the machine: an explicit unwind bound, a wall-clock limit per
# harness file and a cap on the address space of the driver, the compiler and
# CBMC (in KiB). Raise none of them to make a proof pass.
unwind=16
time_limit=10m
memory_limit_kib=$((12 * 1024 * 1024))

kani() {
    (
        ulimit -v "$memory_limit_kib"
        RUSTUP_TOOLCHAIN="$toolchain" timeout --kill-after=30s "$time_limit" \
            "$bundle/bin/kani-driver" "security/kani/$1.rs" \
            --default-unwind "$unwind" --output-format terse "${@:2}"
    )
}

# A harness passes only if every property holds and every `kani::cover!` is
# reachable: an unreachable cover means the harness never sees that case.
status=0
cd "$work_dir/src"
for harness in "${harnesses[@]}"; do
    printf '\nVerifying %s\n' "$harness"
    log="$work_dir/$harness.log"
    if ! kani "$harness" -Z concrete-playback --concrete-playback print 2>&1 | tee "$log"; then
        status=1
    fi
    covers=$(grep -E 'cover properties satisfied' "$log" || true)
    if [[ -n "$covers" ]] && ! awk '{ if ($2 != $4) bad = 1 } END { exit bad }' <<<"$covers"; then
        printf 'Unsatisfied cover in %s\n' "$harness" >&2
        status=1
    fi
    if grep -q 'UNSATISFIABLE' "$log"; then
        printf 'Unreachable cover in %s\n' "$harness" >&2
        status=1
    fi
done

# Each line of mutations.tsv breaks one decision by one line. The matching
# harness must then fail, which shows it is not vacuous. Mutants are applied
# to a scratch copy only.
while IFS=$'\t' read -r harness file from to; do
    [[ -z "$harness" || "$harness" == \#* ]] && continue
    rm -rf "$work_dir/mutant"
    cp -R "$work_dir/src" "$work_dir/mutant"
    if ! python3 - "$work_dir/mutant/$file" "$from" "$to" <<'PY'
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
if text.count(old) != 1:
    sys.exit(f"mutation does not match exactly once: {old!r}")
open(path, "w").write(text.replace(old, new))
PY
    then
        status=1
        continue
    fi
    printf '\nMutant of %s: %s -> %s\n' "$harness" "$from" "$to"
    (cd "$work_dir/mutant" && kani "$harness" >"$work_dir/mutant.log" 2>&1) || true
    # Only a failed property counts: a mutant that does not compile proves nothing
    if grep -q 'VERIFICATION:- FAILED' "$work_dir/mutant.log"; then
        printf 'detected\n'
    else
        printf 'NOT DETECTED: %s\n' "$harness" >&2
        tail -n 20 "$work_dir/mutant.log" >&2
        status=1
    fi
done < "$work_dir/src/security/kani/mutations.tsv"
exit "$status"
