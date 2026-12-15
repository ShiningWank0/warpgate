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

harnesses=(ticket_redemption ssh_session_deadline ssh_channel_policy mfa_policy ticket_requests agent_policy chat_approval)
# The redaction view's harness files: each harness in them runs on its own.
redact_files=(redact_path redact_types redact_tree)
# The SFTP audit parser's harness file: each harness in it runs on its own.
# They and their mutants run only with KANI_SUITE=sftp, in a job of their own.
sftp_files=(sftp_audit)
# The terminal input bounds' harness file: each harness in it runs on its own.
# They and their mutants run only with KANI_SUITE=terminal, in a job of their own.
terminal_files=(terminal_input)
# The entry point gate's harness file (users' disabled entry points): each
# harness in it runs on its own. They and their mutants run only with
# KANI_SUITE=entry, in a job of their own.
entry_files=(entry_point_policy)
# The secret masker's harness file (registered secret values withheld from
# session output): each harness in it runs on its own. They and their
# mutants run only with KANI_SUITE=mask, in a job of their own.
mask_files=(secret_mask)
# Registered commands and role command permissions: each harness in the
# file runs on its own. They and their mutants run only with
# KANI_SUITE=commands, in a job of their own.
commands_files=(registered_commands)
# The recording encryption gate (plain, encrypted or refused) and the copy of
# a request body an HTTP recording keeps: each harness in the files runs on
# its own. They and their mutants run only with KANI_SUITE=recording, in a
# job of their own.
recording_files=(recording_gate http_capture)
# Who may approve or reject a login from Slack or Discord, and who may
# cancel an approval from Slack or Discord: each harness in the files runs on its own. They and
# their mutants run only with KANI_SUITE=login, in a job of their own.
login_files=(chat_login_approval chat_cancel)
sources=(
    warpgate-common/src/ticket_policy.rs
    warpgate-common/src/ssh_channel_policy.rs
    warpgate-common/src/auth/mfa_policy.rs
    warpgate-common/src/ticket_request_policy.rs
    warpgate-common/src/agent_policy.rs
    warpgate-common/src/chat_approval_policy.rs
    warpgate-common/src/role_command_policy.rs
    warpgate-protocol-ssh/src/server/session_deadline.rs
    warpgate-named-ops/src/decision.rs
    warpgate-protocol-ssh/src/sftp_parser.rs
    warpgate-protocol-ssh/src/sftp_rules.rs
    warpgate-common/src/terminal_input.rs
    warpgate-common/src/auth/entry_point_policy.rs
    warpgate-common/src/secret_mask.rs
    warpgate-common/src/recording_gate.rs
    warpgate-common/src/http_capture.rs
)

# The standalone driver can leave build files next to its input on failure.
mkdir "$work_dir/src"
(
    cd "$repo_dir"
    for harness in "${harnesses[@]}" "${redact_files[@]}" "${sftp_files[@]}" "${terminal_files[@]}" "${entry_files[@]}" "${mask_files[@]}" "${commands_files[@]}" "${recording_files[@]}" "${login_files[@]}"; do
        cp --parents -- "security/kani/$harness.rs" "$work_dir/src"
    done
    cp --parents -- "${sources[@]}" security/kani/mutations.tsv warpgate-redact/src/core/*.rs "$work_dir/src"
)

# Every harness is small: loops run at most a handful of times and the
# solver finishes in seconds to a few minutes. The limits make a blow-up fail
# fast instead of exhausting the machine: an explicit unwind bound, a
# wall-clock limit per run and a cap on the address space of the driver, the
# compiler and CBMC (in KiB; the hosted runner has 16 GB). Raise none of them
# to make a proof pass. Every redaction harness also sets its own unwind
# bound; theirs is only the default for a loop left without one.
unwind=16
redact_unwind=8
time_limit=5m
memory_limit_kib=$((10 * 1024 * 1024))
# Worst case for the job (the workflow's limit must stay above it):
# 7 harness files + 39 mutants + 11 redaction harnesses at 5 min, and one
# redaction harness at 10 min = 295 min.
# Worst case with KANI_SUITE=sftp (its job's limit must stay above it):
# 8 SFTP harnesses + 12 SFTP mutants at 5 min = 100 min.
# Worst case with KANI_SUITE=terminal (its job's limit must stay above it):
# 4 terminal input harnesses + 5 terminal input mutants at 5 min = 45 min.
# Worst case with KANI_SUITE=entry (its job's limit must stay above it):
# 2 entry point harnesses + 5 entry point mutants at 5 min = 35 min.
# Worst case with KANI_SUITE=mask (its job's limit must stay above it):
# 5 secret masker harnesses + 11 secret masker mutants at 5 min = 80 min.
# Worst case with KANI_SUITE=commands (its job's limit must stay above it):
# 7 registered command harnesses + 15 of their mutants at 5 min = 110 min.
# Worst case with KANI_SUITE=recording (its job's limit must stay above it):
# 2 recording gate harnesses + 5 recording gate mutants + 3 HTTP body copy
# harnesses + 2 HTTP body copy mutants at 5 min = 60 min.
# Worst case with KANI_SUITE=login (its job's limit must stay above it):
# 4 login approval harnesses + 6 login approval mutants + 3 cancel harnesses
# + 7 cancel mutants at 5 min = 100 min.
limit_for() {
    case "$1" in
        version_alphabet_and_length) echo 10m ;;
        *) echo "$time_limit" ;;
    esac
}

# kani FILE LIMIT UNWIND [ARGS...]
kani() {
    local file=$1 limit=$2 bound=$3
    shift 3
    (
        ulimit -v "$memory_limit_kib"
        RUSTUP_TOOLCHAIN="$toolchain" exec timeout --kill-after=30s "$limit" \
            "$bundle/bin/kani-driver" "security/kani/$file.rs" \
            --default-unwind "$bound" --output-format terse "$@"
    )
}

# Records a failure for LABEL when the run timed out, hit the memory cap,
# failed a property, or left a `kani::cover!` unsatisfied or unreachable
# (such a harness never sees that case).
judge() {
    local label=$1 rc=$2 log=$3
    if [[ $rc -eq 124 || $rc -eq 137 ]]; then
        printf 'TIMEOUT: %s\n' "$label" >&2
        status=1
    elif [[ $rc -ne 0 ]]; then
        if grep -qiE 'bad_alloc|out of memory|cannot allocate memory|memory allocation of' "$log" ||
            { grep -qE '\*\* 0 of [0-9]+ failed' "$log" && ! grep -qE 'cover properties satisfied' "$log"; }; then
            # Terse output hides CBMC's own message when it stops.
            printf 'STOPPED, likely at the %s KiB memory limit: %s\n' "$memory_limit_kib" "$label" >&2
        fi
        status=1
    fi
    covers=$(grep -E 'cover properties satisfied' "$log" || true)
    if [[ -n "$covers" ]] && ! awk '{ if ($2 != $4) bad = 1 } END { exit bad }' <<<"$covers"; then
        printf 'Unsatisfied cover in %s\n' "$label" >&2
        status=1
    fi
    if grep -q 'UNSATISFIABLE' "$log"; then
        printf 'Unreachable cover in %s\n' "$label" >&2
        status=1
    fi
}

harnesses_of() {
    awk '/#\[kani::proof\]/ { proof = 1; next } proof && /^fn / { sub(/^fn /, ""); sub(/\(.*/, ""); print; proof = 0 }' \
        "security/kani/$1.rs"
}

status=0
cd "$work_dir/src"

sftp_run=()
terminal_run=()
entry_run=()
mask_run=()
commands_run=()
recording_run=()
login_run=()
case "${KANI_SUITE:-}" in
    sftp)
        harnesses=()
        redact_files=()
        sftp_run=("${sftp_files[@]}")
        ;;
    terminal)
        harnesses=()
        redact_files=()
        terminal_run=("${terminal_files[@]}")
        ;;
    entry)
        harnesses=()
        redact_files=()
        entry_run=("${entry_files[@]}")
        ;;
    mask)
        harnesses=()
        redact_files=()
        mask_run=("${mask_files[@]}")
        ;;
    commands)
        harnesses=()
        redact_files=()
        commands_run=("${commands_files[@]}")
        ;;
    recording)
        harnesses=()
        redact_files=()
        recording_run=("${recording_files[@]}")
        ;;
    login)
        harnesses=()
        redact_files=()
        login_run=("${login_files[@]}")
        ;;
    "") ;;
    *)
        printf 'Unknown KANI_SUITE: %s\n' "$KANI_SUITE" >&2
        exit 1
        ;;
esac

# KANI_FILES (and optionally KANI_HARNESS) select redaction harnesses only;
# the redaction mutation workflow uses them and skips everything else.
if [[ -n "${KANI_FILES:-}" ]]; then
    harnesses=()
    redact_files=($KANI_FILES)
fi

for harness in "${harnesses[@]}"; do
    printf '\nVerifying %s\n' "$harness"
    log="$work_dir/$harness.log"
    rc=0
    kani "$harness" "$time_limit" "$unwind" -Z concrete-playback --concrete-playback print 2>&1 | tee "$log" ||
        rc=${PIPESTATUS[0]}
    judge "$harness" "$rc" "$log"
done

for file in "${redact_files[@]}" "${sftp_run[@]}" "${terminal_run[@]}" "${entry_run[@]}" "${mask_run[@]}" "${commands_run[@]}" "${recording_run[@]}" "${login_run[@]}"; do
    for harness in ${KANI_HARNESS:-$(harnesses_of "$file")}; do
        printf '\nVerifying %s::%s\n' "$file" "$harness"
        log="$work_dir/$file.$harness.log"
        rc=0
        SECONDS=0
        kani "$file" "$(limit_for "$harness")" "$redact_unwind" --harness "$harness" \
            -Z concrete-playback --concrete-playback print 2>&1 | tee "$log" || rc=${PIPESTATUS[0]}
        printf 'Time %s::%s %ss\n' "$file" "$harness" "$SECONDS"
        judge "$file::$harness" "$rc" "$log"
    done
done

[[ -n "${KANI_FILES:-}" ]] && exit "$status"

# Each line of mutations.tsv breaks one decision by one line. The matching
# harness must then fail, which shows it is not vacuous. Mutants are applied
# to a scratch copy only. (The redaction view's mutants run in the
# "Redaction proof mutants" workflow, one job each.)
while IFS=$'\t' read -r harness file from to; do
    [[ -z "$harness" || "$harness" == \#* ]] && continue
    # FILE::HARNESS names one harness of a file. The SFTP audit's rows run
    # only with KANI_SUITE=sftp, the terminal input bounds' rows only with
    # KANI_SUITE=terminal, the entry point gate's rows only with
    # KANI_SUITE=entry, the secret masker's rows only with KANI_SUITE=mask,
    # the registered commands' rows only with KANI_SUITE=commands, the
    # recording gate's rows only with KANI_SUITE=recording, the login
    # approval's rows only with KANI_SUITE=login, and only a suite's rows run
    # with it.
    proof_file=${harness%%::*}
    row_suite=
    if [[ " ${sftp_files[*]} " == *" $proof_file "* ]]; then
        row_suite=sftp
    elif [[ " ${terminal_files[*]} " == *" $proof_file "* ]]; then
        row_suite=terminal
    elif [[ " ${entry_files[*]} " == *" $proof_file "* ]]; then
        row_suite=entry
    elif [[ " ${mask_files[*]} " == *" $proof_file "* ]]; then
        row_suite=mask
    elif [[ " ${commands_files[*]} " == *" $proof_file "* ]]; then
        row_suite=commands
    elif [[ " ${recording_files[*]} " == *" $proof_file "* ]]; then
        row_suite=recording
    elif [[ " ${login_files[*]} " == *" $proof_file "* ]]; then
        row_suite=login
    fi
    [[ "$row_suite" == "${KANI_SUITE:-}" ]] || continue
    args=()
    if [[ "$harness" == *::* ]]; then
        args=(--harness "${harness#*::}")
    fi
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
    (cd "$work_dir/mutant" && kani "$proof_file" "$time_limit" "$unwind" "${args[@]}" >"$work_dir/mutant.log" 2>&1) || true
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
