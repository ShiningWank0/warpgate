#!/usr/bin/env bash
# Decrypts the published recording encryption sample (tests/recording-encryption-sample)
# with the `age` command, running the commands the docs give, word for word.
#
# Each command is kept once, as a string: the script first checks that the docs
# still contain that exact string, then runs it. So a change to the commands in
# the docs fails here until this script is changed to match.
#
# Needs `age` and `tar` on PATH. Run from anywhere; works in a temporary folder
# and does not change the sample.
set -u -o pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
sample="$repo/tests/recording-encryption-sample"
doc="$repo/docs/recording-encryption.md"
readme="$repo/security/README.md"
app_en="$repo/warpgate-web/src/gateway/docs/protocolInfo.ts"
app_ja="$repo/warpgate-web/src/fork-i18n/ja.ts"

# The closed segments of the truncated sample, as docs/recording-encryption.md
# and security/README.md say.
TRUNCATED_BYTES=162521
# The segments in data.ndjson.tar, as docs/recording-encryption.md says.
SEGMENTS=5

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# documented FILE... -- COMMAND: fails unless every FILE contains COMMAND as written
documented() {
    local files=() file
    while [ "$1" != "--" ]; do
        files+=("$1")
        shift
    done
    shift
    for file in "${files[@]}"; do
        grep -qF -- "$1" "$file" || fail "${file#"$repo"/} no longer has: $1"
    done
}

command -v age >/dev/null || fail "age is not on PATH"
echo "age $(age --version)"
tar --version | head -n 1

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# 1. The check in "有効にする前に" of docs/recording-encryption.md
mkdir "$work/sample"
cp "$sample/key.txt" "$sample/data.ndjson" "$sample/data.ndjson.tar" \
    "$sample/data.ndjson.truncated.tar" "$work/sample/"
cd "$work/sample" || fail "cd"

full_unpack='mkdir full && tar -xf data.ndjson.tar -C full'
full_join='for f in full/*.age; do age -d -i key.txt "$f" || break; done | cmp - data.ndjson'
cut_unpack='mkdir cut && tar -xf data.ndjson.truncated.tar -C cut'
cut_join='for f in cut/*.age; do age -d -i key.txt "$f" || break; done > partial.ndjson'
cut_compare="head -c $TRUNCATED_BYTES data.ndjson | cmp - partial.ndjson"
documented "$doc" -- "$full_unpack"
documented "$doc" -- "$full_join"
documented "$doc" -- "$cut_unpack"
documented "$doc" -- "$cut_join"
documented "$doc" -- "$cut_compare"
documented "$doc" -- "(セグメント $SEGMENTS つ)"
documented "$doc" "$readme" -- "先頭 $TRUNCATED_BYTES バイト"

eval "$full_unpack" || fail "$full_unpack"
count=$(find full -name '*.age' | wc -l)
[ "$count" -eq "$SEGMENTS" ] || fail "data.ndjson.tar has $count segments, not $SEGMENTS"
eval "$full_join" || fail "$full_join"
echo "ok: data.ndjson.tar decrypts and joins to data.ndjson"

# tar may report the missing end of the truncated archive as an error (the docs
# say so); what it unpacked is checked below.
eval "$cut_unpack"
echo "tar on data.ndjson.truncated.tar exited with $?"
eval "$cut_join" || fail "$cut_join"
eval "$cut_compare" || fail "$cut_compare"
echo "ok: data.ndjson.truncated.tar decrypts to the first $TRUNCATED_BYTES bytes of data.ndjson"

# 2. The commands on the documentation page of the web UI (English and Japanese)
#    and in "録画を読む" of docs/recording-encryption.md, on a download named ID.data.ndjson.tar
mkdir "$work/download"
cp "$sample/key.txt" "$work/download/"
cp "$sample/data.ndjson.tar" "$work/download/ID.data.ndjson.tar"
cd "$work/download" || fail "cd"

app_unpack='mkdir data && tar -xf ID.data.ndjson.tar -C data'
app_join='for f in data/*.age; do age -d -i key.txt "$f" || break; done > data.ndjson'
documented "$app_en" "$app_ja" "$doc" -- "$app_unpack"
documented "$app_en" "$app_ja" "$doc" -- "$app_join"

eval "$app_unpack" || fail "$app_unpack"
eval "$app_join" || fail "$app_join"
cmp data.ndjson "$sample/data.ndjson" || fail "the page's commands do not give data.ndjson"
echo "ok: the commands on the documentation page give data.ndjson"
