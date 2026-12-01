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

# The standalone driver can leave build files next to its input on failure.
mkdir "$work_dir/src"
(
    cd "$repo_dir"
    cp --parents -- \
        security/kani/ticket_redemption.rs \
        security/kani/ssh_session_deadline.rs \
        warpgate-common/src/ticket_policy.rs \
        warpgate-protocol-ssh/src/server/session_deadline.rs \
        security/kani/redact_*.rs \
        warpgate-redact/src/core/*.rs \
        "$work_dir/src"
)
cd "$work_dir/src"
status=0
# The redaction harnesses run one at a time, each with its own time limit and
# a 10 GiB address-space limit (the hosted runner has 16 GB), so a blow-up
# fails that harness instead of hanging the job or taking the runner down.
# Timeouts and memory exhaustion are failures. The job's limit in
# security-invariants.yml must stay above the sum of the time limits:
# 13 harnesses x 300 s + 1 x 600 s = 75 min, job limit 100 min.
redact_timeout=300
memory_limit_kib=$((10 * 1024 * 1024))
limit_for() {
    case "$1" in
        version_alphabet_and_length) echo 600 ;;
        *) echo "$redact_timeout" ;;
    esac
}
run_one() {
    local file=$1 harness=$2 limit=$3 rc=0
    shift 3
    printf '\nVerifying %s%s\n' "$file" "${harness:+::$harness}"
    (
        ulimit -v "$memory_limit_kib"
        RUSTUP_TOOLCHAIN="$toolchain" exec timeout --kill-after=30 "$limit" \
            "$bundle/bin/kani-driver" "security/kani/$file.rs" "$@" ${harness:+--harness "$harness"} \
            --output-format terse -Z concrete-playback --concrete-playback print
    ) >"$work_dir/log" 2>&1 || rc=$?
    cat "$work_dir/log"
    if [[ $rc -eq 124 || $rc -eq 137 ]]; then
        printf 'TIMEOUT after %ss: %s %s\n' "$limit" "$file" "$harness" >&2
        status=1
    elif grep -qiE 'bad_alloc|out of memory|cannot allocate memory|memory allocation of' "$work_dir/log"; then
        printf 'MEMORY LIMIT (%s KiB) reached: %s %s\n' "$memory_limit_kib" "$file" "$harness" >&2
        status=1
    elif [[ $rc -ne 0 ]]; then
        # Terse output hides CBMC's own messages: a failure without any failed
        # check means the solver stopped, usually at the memory limit.
        if grep -qE '\*\* 0 of [0-9]+ failed' "$work_dir/log" &&
            ! grep -qE 'cover properties satisfied' "$work_dir/log"; then
            printf 'STOPPED without a failed check (likely the %s KiB memory limit): %s %s\n' \
                "$memory_limit_kib" "$file" "$harness" >&2
        fi
        status=1
    fi
    # Kani does not fail on an unsatisfied cover; treat one as a vacuous proof.
    if grep -E '\*\* [0-9]+ of [0-9]+ cover properties satisfied' "$work_dir/log" |
        awk '$2 != $4 { found = 1 } END { exit !found }'; then
        printf 'Unsatisfied cover property in %s %s\n' "$file" "$harness" >&2
        status=1
    fi
}
harnesses_of() {
    awk '/#\[kani::proof\]/ { proof = 1; next } proof && /^fn / { sub(/^fn /, ""); sub(/\(.*/, ""); print; proof = 0 }' \
        "security/kani/$1.rs"
}

# KANI_FILES and KANI_HARNESS select a subset (used by the mutation job).
for file in ${KANI_FILES:-ticket_redemption ssh_session_deadline redact_path redact_types redact_tree}; do
    if [[ "$file" != redact_* ]]; then
        run_one "$file" "" "$redact_timeout"
        continue
    fi
    for harness in ${KANI_HARNESS:-$(harnesses_of "$file")}; do
        SECONDS=0
        run_one "$file" "$harness" "$(limit_for "$harness")" --default-unwind 8
        printf 'Time %s::%s %ss\n' "$file" "$harness" "$SECONDS"
    done
done
exit "$status"
